SamplerState linear_clamp: register(s1);

/* A corner of an instance on its way to the pixels: which instance, and where in window or texture pixels. */
struct Quad {
    float4 position: SV_Position;
    nointerpolation uint id: TEXCOORD0;
    float2 at: TEXCOORD1;
};

/* Returns corner vertex_id of a square from 0 to 1. */
float2 corner(uint vertex_id) {
    return float2(float(vertex_id & 1u), 0.5 * float(vertex_id & 2u));
}

/* Turns a place in pixels of an area of the given size into clip space. */
float4 to_clip(float2 at, float2 size) {
    return float4(at / size * float2(2., -2.) + float2(-1., 1.), 0., 1.);
}

cbuffer PanelPass: register(b2) {
    float2 pass_target_size;
    float2 pass_source_size;
    float2 pass_direction;
    float2 pass_pad;
};

/* A glass panel in window pixels: its place, its copy of the background, its clip and how it looks. */
struct Panel {
    float4 rect;
    float4 cell;
    float4 copied;
    float4 clip;
    float4 tint;
    float radius;
    float blur;
    float bevel;
    float bend;
    float saturation;
    float opacity;
    float shadow;
    float unit;
};

StructuredBuffer<Panel> panels: register(t4);
Texture2D<float4> backdrop: register(t5);

/* Places the copy of the background that a panel blurs. */
Quad blur_vertex(uint vertex_id: SV_VertexID, uint id: SV_InstanceID) {
    Panel panel = panels[id];
    Quad output;
    output.id = id;
    output.at = panel.cell.xy + corner(vertex_id) * panel.cell.zw;
    output.position = to_clip(output.at, pass_source_size);
    return output;
}

/* Blurs a panel's copy in one direction. */
float4 blur_fragment(Quad input): SV_Target {
    Panel panel = panels[input.id];
    float2 low = panel.cell.xy + 0.5;
    float2 high = panel.cell.xy + panel.cell.zw - 0.5;
    float2 stride = pass_direction * max(panel.blur * 0.5, 0.01);
    float3 sum = 0.;
    float weight = 0.;
    [unroll] for (int i = -6; i <= 6; i++) {
        float w = exp(-float(i * i) / 8.);
        float2 at = clamp(input.at + stride * float(i), low, high);
        sum += backdrop.SampleLevel(linear_clamp, at / pass_source_size, 0.).rgb * w;
        weight += w;
    }
    return float4(sum / weight, 1.);
}

/* Places a panel with room for its shadow, within its clip. */
Quad panel_vertex(uint vertex_id: SV_VertexID, uint id: SV_InstanceID) {
    Panel panel = panels[id];
    float2 reach = panel.shadow > 0. ? float2(60., 74.) * panel.unit : 1.;
    float2 low = max(panel.rect.xy - reach, panel.clip.xy);
    float2 high = min(panel.rect.xy + panel.rect.zw + reach, panel.clip.xy + panel.clip.zw);
    Quad output;
    output.id = id;
    output.at = lerp(low, max(low, high), corner(vertex_id));
    output.position = to_clip(output.at, pass_target_size);
    return output;
}

/* Returns the distance from p to the edge of a rounded box around 0, negative inside. */
float rounded_box(float2 p, float2 half_size, float radius) {
    float2 q = abs(p) - half_size + radius;
    return length(max(q, 0.)) + min(max(q.x, q.y), 0.) - radius;
}

/* Returns close to the integral of a normal distribution, for the shadow. */
float2 soft_step(float2 x) {
    return 1. / (1. + exp(-1.7 * x));
}

/* Draws the shadow, the bent and tinted background and the light on the rim of a panel. */
float4 panel_fragment(Quad input): SV_Target {
    Panel panel = panels[input.id];
    float unit = panel.unit;
    float2 half_size = panel.rect.zw * 0.5;
    float2 p = input.at - panel.rect.xy - half_size;
    float d = rounded_box(p, half_size, panel.radius);
    float cover = saturate(0.5 - d);

    float2 s = p - float2(0., 14.) * unit;
    float2 fall = soft_step((half_size - abs(s)) / (18. * unit));
    float shade = panel.shadow * fall.x * fall.y * (1. - cover);
    if (cover <= 0.) {
        return float4(0., 0., 0., shade * panel.opacity);
    }

    float2 q = abs(p) - half_size + panel.radius;
    float2 n = q.x > 0. && q.y > 0. ? q / max(length(q), 1e-4)
             : q.x > q.y ? float2(1., 0.) : float2(0., 1.);
    float k = 1. - saturate(-d / panel.bevel);
    float2 at = input.at - sign(p) * n * k * k * panel.bend;
    float2 in_cell = clamp(at - panel.copied.xy, 1., max(panel.copied.zw - 1., 1.));
    float3 color = backdrop.SampleLevel(
        linear_clamp, (panel.cell.xy + in_cell) / pass_source_size, 0.).rgb;

    float grey = dot(color, float3(0.213, 0.715, 0.072));
    color = lerp(grey.xxx, color, panel.saturation);
    color = lerp(color, panel.tint.rgb, panel.tint.a);

    float soft = max(unit, 0.6);
    float top = saturate(0.5 + rounded_box(p - float2(0., unit), half_size, panel.radius) / soft);
    float left = saturate(0.5 + rounded_box(p - float2(unit, 0.), half_size, panel.radius) / soft);
    float base = saturate(0.5 + rounded_box(p + float2(0., unit), half_size, panel.radius) / soft);
    color = lerp(color, 1., base * 0.2);
    color = lerp(color, 1., left * 0.18);
    color = lerp(color, 1., top * 0.55);

    return float4(color * cover, cover + shade) * panel.opacity;
}

cbuffer GroundPass: register(b3) {
    float2 ground_target_size;
    float2 ground_origin;
    float2 ground_size;
    float ground_unit;
    float ground_pad;
};

/* A point of light in window pixels. */
struct Dot {
    float2 center;
    float radius;
    float glow;
    float3 color;
    float alpha;
};

StructuredBuffer<Dot> dots: register(t4);

static const float3 GROUND = float3(0.098, 0.106, 0.122);

/* Places the ground. */
Quad ground_vertex(uint vertex_id: SV_VertexID) {
    Quad output;
    output.id = 0;
    output.at = corner(vertex_id) * ground_size;
    output.position = to_clip(ground_origin + output.at, ground_target_size);
    return output;
}

/* Draws the dark ground with a small grey dot every 26 units. */
float4 ground_fragment(Quad input): SV_Target {
    float2 at = input.at / ground_unit;
    float2 cell = at - 26. * floor(at / 26.) - 13.;
    float pixel = 1. / ground_unit;
    float dotted = 1. - smoothstep(1.7 - pixel, 1.7 + pixel, length(cell));
    return float4(GROUND + float3(0.27, 0.29, 0.33) * dotted, 1.);
}

/* Places a point of light with room for its glow. */
Quad dot_vertex(uint vertex_id: SV_VertexID, uint id: SV_InstanceID) {
    Dot light = dots[id];
    float reach = light.radius * (light.glow > 0. ? 5. : 1.) + 1.5;
    Quad output;
    output.id = id;
    output.at = (corner(vertex_id) * 2. - 1.) * reach;
    output.position = to_clip(light.center + output.at, ground_target_size);
    return output;
}

/* Draws a point of light: a solid middle and a glow that fades out. */
float4 dot_fragment(Quad input): SV_Target {
    Dot light = dots[input.id];
    float away = length(input.at);
    float cover = saturate(0.5 + light.radius - away);
    float out_there = saturate((away - light.radius) / (light.radius * 4.));
    float glow = light.glow * 0.5 * pow(1. - out_there, 3.) * (1. - cover);
    float3 middle = lerp(light.color, 1., 0.35 * light.glow * saturate(1. - away / max(light.radius, 1e-3)));
    return float4(middle * cover + light.color * glow, cover + glow * 0.6) * light.alpha;
}

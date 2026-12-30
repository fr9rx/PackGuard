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
    float spread;
    float shine;
    float turn;
    float pad;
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

/* Turns a direction by an angle. */
float2 turned(float2 at, float angle) {
    float s, c;
    sincos(angle, s, c);
    return float2(at.x * c - at.y * s, at.x * s + at.y * c);
}

/* Places a panel with room for its shadow and for being turned, within its clip. */
Quad panel_vertex(uint vertex_id: SV_VertexID, uint id: SV_InstanceID) {
    Panel panel = panels[id];
    float2 reach = panel.shadow > 0. ? float2(60., 74.) * panel.unit : 1.;
    reach += abs(sin(panel.turn)) * panel.rect.wz * 0.5;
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

static const float2 LIGHT = float2(-0.5, -0.866);

/* Returns the blurred background of a panel at a place in the window. */
float3 behind(Panel panel, float2 at) {
    float2 in_cell = clamp(at - panel.copied.xy, 1., max(panel.copied.zw - 1., 1.));
    return backdrop.SampleLevel(linear_clamp, (panel.cell.xy + in_cell) / pass_source_size, 0.).rgb;
}

/* Draws a panel as a thick drop of glass: its shadow, the background that its round edge bends and splits into colours,
   its tint, and the light on its rim, which comes from the upper left and leaves at the lower right. */
float4 panel_fragment(Quad input): SV_Target {
    Panel panel = panels[input.id];
    float unit = panel.unit;
    float2 half_size = panel.rect.zw * 0.5;
    float2 p = turned(input.at - panel.rect.xy - half_size, -panel.turn);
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
    n *= float2(p.x < 0. ? -1. : 1., p.y < 0. ? -1. : 1.);
    float k = 1. - saturate(-d / panel.bevel);
    float slope = 1. - sqrt(saturate(1. - k * k));
    float2 out_there = turned(n, panel.turn);
    float2 shift = out_there * slope * panel.bend;
    float3 color = behind(panel, input.at - shift);
    if (panel.spread > 0. && slope > 0.002) {
        color.r = behind(panel, input.at - shift * (1. - panel.spread)).r;
        color.b = behind(panel, input.at - shift * (1. + panel.spread)).b;
    }

    float grey = dot(color, float3(0.213, 0.715, 0.072));
    color = max(lerp(grey.xxx, color, panel.saturation), 0.);
    color = lerp(color, panel.tint.rgb, panel.tint.a);

    float facing = dot(turned(out_there, panel.turn * 5.), LIGHT);
    float front = pow(saturate(facing), 1.4);
    float back = pow(saturate(-facing), 2.2);
    float along = saturate(0.5 - 0.5 * dot(p / half_size, -LIGHT) * 0.7);
    float rim = saturate(1. + d / (1.7 * max(unit, 0.6)));
    float glow = k * k * k;
    float light = rim * (0.13 + front * lerp(0.35, 0.85, along) + back * 0.42)
                + glow * (0.02 + front * 0.22 + back * 0.13)
                + 0.03 * saturate(0.5 - p.y / panel.rect.w);
    color = lerp(color, 1., saturate(light * panel.shine));
    color *= 1. - glow * 0.16 * panel.shine * (1. - rim) * (1. - front);

    return float4(color * cover, cover + shade) * panel.opacity;
}

cbuffer GroundPass: register(b3) {
    float2 ground_target_size;
    float2 ground_origin;
    float2 ground_size;
    float ground_unit;
    float ground_pad;
};

/* A point in window pixels. */
struct Dot {
    float2 center;
    float radius;
    float ring;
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

/* Returns a number from 0 to 1 that looks random but is the same every time for a place. */
float chance(float2 at) {
    float3 mixed = frac(float3(at.xyx) * 0.1031);
    mixed += dot(mixed, mixed.yzx + 33.33);
    return frac((mixed.x + mixed.y) * mixed.z);
}

/* Draws the dark ground: faint lines of made-up code, each a row of words of different lengths behind an indent, with
   sharp edges that glass can bend. */
float4 ground_fragment(Quad input): SV_Target {
    float2 at = input.at / ground_unit;
    float pixel = 1. / ground_unit;
    float row = floor(at.y / 26.);
    float across = at.x / 26. + 40. * chance(float2(row, 3.));
    float word = floor(across / 4.);
    float2 inside = float2(across - 4. * word, (at.y - 26. * row - 13.) / 26.) * 26.;
    float length_of = 18. + 74. * chance(float2(word, row));
    float2 q = float2(abs(inside.x - 6. - length_of * 0.5) - length_of * 0.5 + 2., abs(inside.y));
    float d = length(max(q, 0.)) - 2.;
    float drawn = 1. - smoothstep(-pixel, pixel, d);
    float strength = 0.45 + 0.55 * chance(float2(word + 17., row + 5.));
    drawn *= strength * step(0.22, chance(float2(word + 51., row)));
    return float4(GROUND * 0.85 + float3(0.085, 0.10, 0.13) * drawn, 1.);
}

/* Places a point with room for its ring. */
Quad dot_vertex(uint vertex_id: SV_VertexID, uint id: SV_InstanceID) {
    Dot light = dots[id];
    float reach = light.radius * (light.ring > 0. ? 2. : 1.) + 1.5;
    Quad output;
    output.id = id;
    output.at = (corner(vertex_id) * 2. - 1.) * reach;
    output.position = to_clip(light.center + output.at, ground_target_size);
    return output;
}

/* Draws a point: a solid middle and, for one that matters, a thin ring around it. */
float4 dot_fragment(Quad input): SV_Target {
    Dot light = dots[input.id];
    float away = length(input.at);
    float cover = saturate(0.5 + light.radius - away);
    float thick = max(light.radius * 0.13, 0.6);
    float ring = light.ring * 0.75 * saturate(0.5 + thick - abs(away - light.radius * 1.75));
    return float4(light.color * (cover + ring), cover + ring) * light.alpha;
}

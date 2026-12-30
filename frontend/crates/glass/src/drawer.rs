use std::sync::Mutex;

use anyhow::Result;
use bytemuck::{Pod, Zeroable};
use gpui::{Bounds, PaintGlass, Pixels};
use gpui_renderer_d3d11::{GlassDrawer, GlassFrame};
use windows::Win32::Graphics::{
    Direct3D::D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP,
    Direct3D11::*,
    Dxgi::Common::{DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM},
};

use crate::gpu::{self, Blend, List, Pipeline, Texture, Timer};
use crate::{Dot, PanelStyle};

const CELL_GAP: u32 = 4;
const LARGEST: u32 = 16_384;
const WIDEST_ROW: u32 = 2_048;
const RING_REACH: f32 = 2.0;

/// What the drawer knows about its work: frames drawn, chip time of a recent one, blur steps lowered and bytes kept.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub frames: u64,
    pub gpu_ms: f32,
    pub lowered_quality: u32,
    pub texture_bytes: u64,
}

static STATS: Mutex<Stats> = Mutex::new(Stats {
    frames: 0,
    gpu_ms: 0.0,
    lowered_quality: 0,
    texture_bytes: 0,
});

/// Returns the latest numbers from the most recently drawn window.
pub fn stats() -> Stats {
    *STATS.lock().unwrap()
}

pub(crate) enum Item {
    Panel(PanelItem),
    Ground(GroundItem),
}

/// A panel to draw: origin and size in window pixels, its look and the pixels per logical pixel.
pub(crate) struct PanelItem {
    pub rect: [f32; 4],
    pub style: PanelStyle,
    pub unit: f32,
}

/// The constants of the blur and panel shaders.
#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct PanelPass {
    target_size: [f32; 2],
    source_size: [f32; 2],
    direction: [f32; 2],
    pad: [f32; 2],
}

/// A panel as the shaders read it.
#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct PanelInstance {
    rect: [f32; 4],
    cell: [f32; 4],
    copied: [f32; 4],
    clip: [f32; 4],
    tint: [f32; 4],
    radius: f32,
    blur: f32,
    bevel: f32,
    bend: f32,
    saturation: f32,
    opacity: f32,
    shadow: f32,
    unit: f32,
    spread: f32,
    shine: f32,
    turn: f32,
    pad: f32,
}

/// Puts the copies of what is behind the panels into one texture, in rows, because a texture can only be so wide.
#[derive(Default)]
struct Shelves {
    widest: u32,
    at: [u32; 2],
    row: u32,
    size: [u32; 2],
}

impl Shelves {
    /// Starts with no copies; a row is at most `widest` pixels wide unless a single copy is wider.
    fn new(widest: u32) -> Self {
        Self {
            widest,
            ..Self::default()
        }
    }

    /// Returns the corner where a copy of this size goes, or nothing when the texture cannot be that large.
    fn place(&mut self, width: u32, height: u32) -> Option<[u32; 2]> {
        if self.at[0] > 0 && self.at[0] + width > self.widest {
            self.at = [0, self.at[1] + self.row + CELL_GAP];
            self.row = 0;
        }
        let corner = self.at;
        let end = [corner[0] + width, corner[1] + height];
        if end.iter().any(|length| *length > LARGEST) {
            return None;
        }
        self.at[0] = end[0] + CELL_GAP;
        self.row = self.row.max(height);
        self.size = [self.size[0].max(end[0]), self.size[1].max(end[1])];
        Some(corner)
    }
}

/// Returns the pixels of the window that a panel may show, as left, top, right and bottom: those behind it, also when it
/// is turned.
fn seen(panel: &PanelItem, window: [f32; 2]) -> [f32; 4] {
    let [x, y, w, h] = panel.rect;
    let turn = panel.style.turn.sin().abs() / 2.0;
    let (more_x, more_y) = (h * turn, w * turn);
    let left = (x - more_x).floor().clamp(0.0, window[0]);
    let top = (y - more_y).floor().clamp(0.0, window[1]);
    [
        left,
        top,
        (x + w + more_x).ceil().clamp(left, window[0]),
        (y + h + more_y).ceil().clamp(top, window[1]),
    ]
}

/// The constants of the ground and dot shaders.
#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct GroundPass {
    target_size: [f32; 2],
    origin: [f32; 2],
    size: [f32; 2],
    unit: f32,
    pad: f32,
}

/// A point as the shaders read it.
#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct DotInstance {
    center: [f32; 2],
    radius: f32,
    ring: f32,
    color: [f32; 3],
    alpha: f32,
}

/// The ground and the points on it that can be seen, ready to draw.
pub(crate) struct GroundItem {
    pass: GroundPass,
    dots: Vec<DotInstance>,
}

impl GroundItem {
    /// Turns logical pixels into window pixels and leaves out points that lie outside `bounds` or are invisible.
    pub fn new(bounds: Bounds<Pixels>, unit: f32, dots: &[Dot]) -> Self {
        let origin: [f32; 2] = [bounds.origin.x.into(), bounds.origin.y.into()];
        let size: [f32; 2] = [bounds.size.width.into(), bounds.size.height.into()];
        let inside = |dot: &&Dot| {
            let reach = dot.radius * RING_REACH;
            dot.alpha > 0.0
                && (0..2).all(|axis| {
                    dot.center[axis] + reach > origin[axis]
                        && dot.center[axis] - reach < origin[axis] + size[axis]
                })
        };
        Self {
            pass: GroundPass {
                target_size: [0.0; 2],
                origin: origin.map(|value| value * unit),
                size: size.map(|value| value * unit),
                unit,
                pad: 0.0,
            },
            dots: dots
                .iter()
                .filter(inside)
                .map(|dot| DotInstance {
                    center: dot.center.map(|value| value * unit),
                    radius: dot.radius * unit,
                    ring: dot.ring,
                    color: dot.color,
                    alpha: dot.alpha,
                })
                .collect(),
        }
    }
}

macro_rules! shader {
    ($name:literal) => {
        include_bytes!(concat!(env!("OUT_DIR"), "/", $name, ".cso"))
    };
}

/// Makes the drawer of a window; GPUI's renderer calls it.
pub(crate) fn create(device: &ID3D11Device) -> Result<Box<dyn GlassDrawer>> {
    Ok(Box::new(Drawer::new(device)?))
}

/// Draws glass items into the frame of GPUI's Direct3D 11 renderer.
struct Drawer {
    sampler: Option<ID3D11SamplerState>,
    depth_tested: ID3D11DepthStencilState,
    depth_ignored: ID3D11DepthStencilState,
    blur: Pipeline,
    panel: Pipeline,
    panel_pass: Option<ID3D11Buffer>,
    panels: List<PanelInstance>,
    backdrop: Option<Texture>,
    blurred: [Option<Texture>; 2],
    ground: Pipeline,
    dot: Pipeline,
    ground_pass: Option<ID3D11Buffer>,
    dots: List<DotInstance>,
    timer: Timer,
    quality: Quality,
}

impl Drawer {
    /// Makes everything that does not depend on the size of the window.
    fn new(device: &ID3D11Device) -> Result<Self> {
        let pipeline =
            |vertex: &[u8], fragment: &[u8], blend| Pipeline::new(device, vertex, fragment, blend);
        Ok(Self {
            sampler: Some(gpu::linear_sampler(device)?),
            depth_tested: gpu::depth_state(device, true)?,
            depth_ignored: gpu::depth_state(device, false)?,
            blur: pipeline(
                shader!("blur_vertex"),
                shader!("blur_fragment"),
                Blend::Replace,
            )?,
            panel: pipeline(
                shader!("panel_vertex"),
                shader!("panel_fragment"),
                Blend::Over,
            )?,
            panel_pass: Some(gpu::constants::<PanelPass>(device)?),
            panels: List::new(device, 8)?,
            backdrop: None,
            blurred: [None, None],
            ground: pipeline(
                shader!("ground_vertex"),
                shader!("ground_fragment"),
                Blend::Replace,
            )?,
            dot: pipeline(shader!("dot_vertex"), shader!("dot_fragment"), Blend::Over)?,
            ground_pass: Some(gpu::constants::<GroundPass>(device)?),
            dots: List::new(device, 256)?,
            timer: Timer::new(device)?,
            quality: Quality::default(),
        })
    }

    /// Draws panels that do not overlap: copies what is behind them into one texture, blurs that twice and bends it.
    fn draw_panels(
        &mut self,
        frame: &GlassFrame<'_>,
        items: &[(&PaintGlass, &PanelItem)],
    ) -> Result<()> {
        let context = frame.context;
        let window = [frame.viewport.Width, frame.viewport.Height];

        let mut instances = Vec::with_capacity(items.len());
        let mut copies = Vec::with_capacity(items.len());
        let mut shelves = Shelves::new((window[0] as u32).max(WIDEST_ROW));
        for (item, panel) in items {
            let [_, _, w, h] = panel.rect;
            let [left, top, right, bottom] = seen(panel, window);
            let clip = item.content_mask.bounds;
            let is_hidden = clip.size.width.as_f32() <= 0.0 || clip.size.height.as_f32() <= 0.0;
            if right - left < 1.0 || bottom - top < 1.0 || is_hidden {
                continue;
            }
            let size = [right - left, bottom - top];
            let Some(corner) = shelves.place(size[0] as u32, size[1] as u32) else {
                continue;
            };
            copies.push((
                corner,
                D3D11_BOX {
                    left: left as u32,
                    top: top as u32,
                    front: 0,
                    right: right as u32,
                    bottom: bottom as u32,
                    back: 1,
                },
            ));
            let unit = panel.unit * panel.style.scale;
            instances.push(PanelInstance {
                rect: panel.rect,
                cell: [corner[0] as f32, corner[1] as f32, size[0], size[1]],
                copied: [left, top, size[0], size[1]],
                clip: [
                    clip.origin.x,
                    clip.origin.y,
                    clip.size.width,
                    clip.size.height,
                ]
                .map(|value| value.as_f32()),
                tint: panel.style.tint,
                radius: (panel.style.corner_radius * unit).min(w.min(h) / 2.0),
                blur: panel.style.blur * unit,
                bevel: panel.style.bevel * unit,
                bend: panel.style.bend * unit,
                saturation: 1.5,
                opacity: panel.style.opacity,
                shadow: panel.style.shadow,
                unit,
                spread: panel.style.spread,
                shine: panel.style.shine,
                turn: panel.style.turn,
                pad: 0.0,
            });
        }
        if instances.is_empty() {
            return Ok(());
        }

        let format = DXGI_FORMAT_B8G8R8A8_UNORM;
        let [width, height] = shelves.size;
        let backdrop = at_least(&mut self.backdrop, frame.device, format, width, height)?;
        let (source_width, source_height) = (backdrop.width, backdrop.height);
        for ([x, y], area) in &copies {
            unsafe {
                context.CopySubresourceRegion(
                    &backdrop.texture,
                    0,
                    *x,
                    *y,
                    0,
                    frame.target,
                    0,
                    Some(area),
                );
            }
        }
        self.panels.write(frame.device, context, &instances)?;

        let shrink = 2 << self.quality.lowered;
        let source_size = [source_width as f32, source_height as f32];
        let blurred_size = [source_width / shrink, source_height / shrink];
        for texture in &mut self.blurred {
            exactly(
                texture,
                frame.device,
                format,
                blurred_size[0],
                blurred_size[1],
            )?;
        }
        let [Some(sideways), Some(finished)] = &self.blurred else {
            unreachable!("just created")
        };

        unsafe {
            context.OMSetDepthStencilState(&self.depth_ignored, 0);
            context.VSSetConstantBuffers(2, Some(std::slice::from_ref(&self.panel_pass)));
            context.PSSetConstantBuffers(2, Some(std::slice::from_ref(&self.panel_pass)));
            context.VSSetShaderResources(4, Some(std::slice::from_ref(&self.panels.view)));
            context.PSSetShaderResources(4, Some(std::slice::from_ref(&self.panels.view)));
        }
        let constants = self.panel_pass.as_ref().expect("created with the drawer");
        let pass = PanelPass {
            target_size: window,
            source_size,
            direction: [0.0; 2],
            pad: [0.0; 2],
        };
        for (from, to, direction) in [
            (backdrop, sideways, [1.0, 0.0]),
            (sideways, finished, [0.0, 1.0]),
        ] {
            gpu::write(context, constants, &[PanelPass { direction, ..pass }])?;
            set_target(context, to);
            unsafe { context.PSSetShaderResources(5, Some(std::slice::from_ref(&from.resource))) };
            self.blur.draw(context, instances.len());
            unsafe { context.PSSetShaderResources(5, Some(&[None])) };
        }

        gpu::write(context, constants, &[pass])?;
        self.set_frame_target(frame);
        unsafe {
            context.PSSetShaderResources(5, Some(std::slice::from_ref(&finished.resource)));
        }
        self.panel.draw(context, instances.len());
        unsafe { context.PSSetShaderResources(5, Some(&[None])) };
        Ok(())
    }

    /// Draws the ground and then the points on it.
    fn draw_ground(&mut self, frame: &GlassFrame<'_>, item: &GroundItem) -> Result<()> {
        let context = frame.context;
        let pass = GroundPass {
            target_size: [frame.viewport.Width, frame.viewport.Height],
            ..item.pass
        };
        let constants = self.ground_pass.as_ref().expect("created with the drawer");
        gpu::write(context, constants, &[pass])?;
        self.set_frame_target(frame);
        unsafe {
            context.VSSetConstantBuffers(3, Some(std::slice::from_ref(&self.ground_pass)));
            context.PSSetConstantBuffers(3, Some(std::slice::from_ref(&self.ground_pass)));
        }
        self.ground.draw(context, 1);
        if !item.dots.is_empty() {
            self.dots.write(frame.device, context, &item.dots)?;
            unsafe {
                context.VSSetShaderResources(4, Some(std::slice::from_ref(&self.dots.view)));
                context.PSSetShaderResources(4, Some(std::slice::from_ref(&self.dots.view)));
            }
            self.dot.draw(context, item.dots.len());
        }
        Ok(())
    }

    /// Makes later drawing go to the window again.
    fn set_frame_target(&self, frame: &GlassFrame<'_>) {
        unsafe {
            frame
                .context
                .OMSetRenderTargets(Some(&[Some(frame.target_view.clone())]), frame.depth_view);
            frame.context.RSSetViewports(Some(&[frame.viewport]));
            frame.context.OMSetDepthStencilState(&self.depth_tested, 0);
        }
    }

    /// Returns the bytes in the textures that are kept between frames.
    fn texture_bytes(&self) -> u64 {
        [&self.backdrop, &self.blurred[0], &self.blurred[1]]
            .into_iter()
            .flatten()
            .map(|texture| u64::from(texture.width) * u64::from(texture.height) * 4)
            .sum()
    }
}

impl GlassDrawer for Drawer {
    /// Starts measuring a frame and publishes the numbers of an earlier one.
    fn begin_frame(&mut self, frame: &GlassFrame<'_>) -> Result<()> {
        let milliseconds = self.timer.begin(frame.context);
        if let Some(milliseconds) = milliseconds {
            self.quality.update(milliseconds);
        }
        let mut stats = STATS.lock().unwrap();
        stats.frames += 1;
        stats.gpu_ms = milliseconds.unwrap_or(stats.gpu_ms);
        stats.lowered_quality = self.quality.lowered;
        stats.texture_bytes = self.texture_bytes();
        Ok(())
    }

    /// Draws one batch of items; its panels do not overlap, so they share one copy of the frame.
    fn draw(&mut self, frame: &GlassFrame<'_>, items: &[PaintGlass]) -> Result<()> {
        unsafe {
            frame
                .context
                .IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
            frame
                .context
                .PSSetSamplers(1, Some(std::slice::from_ref(&self.sampler)));
        }
        let mut panels = Vec::new();
        for glass in items {
            match glass.item.downcast_ref::<Item>() {
                Some(Item::Panel(panel)) => panels.push((glass, panel)),
                Some(Item::Ground(ground)) => self.draw_ground(frame, ground)?,
                None => anyhow::bail!("the scene has glass of an unknown kind"),
            }
        }
        self.draw_panels(frame, &panels)
    }

    /// Stops measuring the frame.
    fn end_frame(&mut self, frame: &GlassFrame<'_>) -> Result<()> {
        self.timer.end(frame.context);
        Ok(())
    }
}

/// How often the blur's resolution is halved, and how many slow or fast frames came in a row.
#[derive(Default)]
struct Quality {
    lowered: u32,
    slow: u32,
    fast: u32,
}

impl Quality {
    /// Lowers the blur's resolution when frames take too long, and raises it again later.
    fn update(&mut self, milliseconds: f32) {
        self.slow = if milliseconds > 13.0 {
            self.slow + 1
        } else {
            0
        };
        self.fast = if milliseconds < 7.0 { self.fast + 1 } else { 0 };
        if self.slow >= 4 && self.lowered < 2 {
            self.lowered += 1;
            self.slow = 0;
        } else if self.fast >= 240 && self.lowered > 0 {
            self.lowered -= 1;
            self.fast = 0;
        }
    }
}

/// Makes later drawing go to all of `texture`.
fn set_target(context: &ID3D11DeviceContext, texture: &Texture) {
    let viewport = D3D11_VIEWPORT {
        Width: texture.width as f32,
        Height: texture.height as f32,
        MaxDepth: 1.0,
        ..Default::default()
    };
    unsafe {
        context.OMSetRenderTargets(Some(std::slice::from_ref(&texture.target)), None);
        context.RSSetViewports(Some(&[viewport]));
    }
}

/// Makes sure the texture has exactly this size.
fn exactly(
    texture: &mut Option<Texture>,
    device: &ID3D11Device,
    format: DXGI_FORMAT,
    width: u32,
    height: u32,
) -> Result<()> {
    let fits = texture
        .as_ref()
        .is_some_and(|t| t.width == width.max(1) && t.height == height.max(1));
    if !fits {
        *texture = None;
        *texture = Some(Texture::new(device, format, width, height)?);
    }
    Ok(())
}

/// Makes sure the texture has room for this size. It only grows, in steps, so a panel that changes size does not
/// create a texture for every frame.
fn at_least<'a>(
    texture: &'a mut Option<Texture>,
    device: &ID3D11Device,
    format: DXGI_FORMAT,
    width: u32,
    height: u32,
) -> Result<&'a Texture> {
    let old = texture.as_ref().map_or((0, 0), |t| (t.width, t.height));
    if old.0 < width || old.1 < height {
        let width = old.0.max(width.next_multiple_of(128));
        let height = old.1.max(height.next_multiple_of(128));
        *texture = None;
        *texture = Some(Texture::new(device, format, width, height)?);
    }
    Ok(texture.as_ref().expect("just created"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{point, px, size};

    /// Returns a visible point at a place.
    fn dot(x: f32, y: f32) -> Dot {
        Dot {
            center: [x, y],
            radius: 4.0,
            color: [1.0; 3],
            alpha: 1.0,
            ring: 0.0,
        }
    }

    #[test]
    fn only_points_that_can_be_seen_are_drawn() {
        let bounds = Bounds {
            origin: point(px(100.0), px(0.0)),
            size: size(px(400.0), px(300.0)),
        };
        let hidden = Dot {
            alpha: 0.0,
            ..dot(200.0, 100.0)
        };
        let dots = [
            dot(200.0, 100.0),
            dot(95.0, 100.0),
            dot(20.0, 100.0),
            dot(200.0, 900.0),
            hidden,
        ];
        let item = GroundItem::new(bounds, 1.5, &dots);
        assert_eq!(item.dots.len(), 2);
        assert_eq!(item.dots[0].center, [300.0, 150.0]);
        assert_eq!(item.dots[0].radius, 6.0);
    }

    #[test]
    fn many_wide_panels_go_into_rows_that_do_not_touch() {
        let mut shelves = Shelves::new(2_000);
        let sizes = [(1_200, 40), (700, 90), (1_200, 30), (2_500, 10), (5, 5)];
        let corners: Vec<_> = sizes
            .iter()
            .map(|(width, height)| shelves.place(*width, *height).unwrap())
            .collect();
        assert_eq!(corners, [[0, 0], [1_204, 0], [0, 94], [0, 128], [0, 142]]);
        assert_eq!(shelves.size, [2_500, 147]);
        assert_eq!(shelves.place(LARGEST + 1, 10), None);
        assert!((0..600).filter_map(|_| shelves.place(1_500, 40)).count() < 600);
        assert!(shelves.size[1] <= LARGEST);
    }

    #[test]
    fn a_turned_panel_shows_more_of_what_is_behind_it() {
        let mut panel = PanelItem {
            rect: [100.0, 100.0, 400.0, 200.0],
            style: PanelStyle::new(10.0, 5.0),
            unit: 1.0,
        };
        assert_eq!(seen(&panel, [1000.0; 2]), [100.0, 100.0, 500.0, 300.0]);
        panel.style.turn = -0.1;
        assert_eq!(seen(&panel, [1000.0; 2]), [90.0, 80.0, 510.0, 320.0]);
        assert_eq!(seen(&panel, [450.0; 2]), [90.0, 80.0, 450.0, 320.0]);
    }

    #[test]
    fn slow_frames_lower_the_blur_and_fast_ones_raise_it_again() {
        let mut quality = Quality::default();
        (0..4).for_each(|_| quality.update(20.0));
        assert_eq!(quality.lowered, 1);
        (0..240).for_each(|_| quality.update(3.0));
        assert_eq!(quality.lowered, 0);
    }
}

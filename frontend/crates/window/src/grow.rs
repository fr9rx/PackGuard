use gpui::{
    AnyElement, App, Bounds, Element, ElementId, GlobalElementId, InspectorElementId, IntoElement,
    LayoutId, Pixels, Point, Window,
};
use packguard_glass::{PanelStyle, paint_panel};

/// Returns where something lies while the box around it has grown to a scale around `origin`.
pub fn scaled(bounds: Bounds<Pixels>, origin: Point<Pixels>, scale: f32) -> Bounds<Pixels> {
    Bounds {
        origin: origin + (bounds.origin - origin) * scale,
        size: bounds.size.map(|length| length * scale),
    }
}

/// Wraps `child` in glass and scales both around `origin`, so that the box grows out of that point.
pub fn grow(child: impl IntoElement, style: PanelStyle, origin: Point<Pixels>, scale: f32) -> Grow {
    Grow {
        child: child.into_any_element(),
        style,
        origin,
        scale,
    }
}

/// A glass box that grows out of a point, with its text growing along.
pub struct Grow {
    child: AnyElement,
    style: PanelStyle,
    origin: Point<Pixels>,
    scale: f32,
}

impl Element for Grow {
    type RequestLayoutState = ();
    type PrepaintState = ();

    /// Has no state of its own.
    fn id(&self) -> Option<ElementId> {
        None
    }

    /// Has no place in the source to show.
    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    /// Takes the room of its child at full size.
    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, ()) {
        (self.child.request_layout(window, cx), ())
    }

    /// Prepares its child.
    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        _: Bounds<Pixels>,
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) {
        self.child.prepaint(window, cx);
    }

    /// Paints the glass at its scale and the child on it.
    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut (),
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) {
        let (origin, scale) = (self.origin, self.scale);
        paint_panel(
            window,
            scaled(bounds, origin, scale),
            PanelStyle {
                scale,
                ..self.style
            },
        );
        window.with_text_transformation(scale, origin, |window| self.child.paint(window, cx));
    }
}

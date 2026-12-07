//! Place the capture header, plugin list, work pane, and controls.

use ratatui::layout::{Margin, Rect};

const WIDE_MIN_WIDTH: u16 = 100;
const FRAME_MIN_WIDTH: u16 = 32;
const FRAME_MIN_HEIGHT: u16 = 16;

pub struct LayoutAreas {
    pub framed: bool,
    pub header: Rect,
    pub header_rule: Rect,
    pub plugins: Rect,
    pub divider: Rect,
    pub work: Rect,
    pub status: Rect,
}

pub fn split(area: Rect) -> LayoutAreas {
    let wide = area.width >= WIDE_MIN_WIDTH;
    let framed = area.width >= FRAME_MIN_WIDTH && area.height >= FRAME_MIN_HEIGHT;
    let area = if framed {
        area.inner(Margin::new(1, 1))
    } else {
        area
    };
    let (header, rest) = top(area, if framed { 1 } else { 3 });
    let (header_rule, rest) = top(rest, u16::from(framed));
    let controls_height = if framed {
        2 + u16::from(area.height >= 18)
    } else {
        1
    };
    let (body, status) = top(rest, rest.height.saturating_sub(controls_height));
    let (plugins, divider, work) = if wide {
        let list_width = (body.width / 3).clamp(24, 44);
        let list = Rect::new(body.x, body.y, list_width, body.height);
        let divider = Rect::new(list.right(), body.y, 1, body.height);
        let work = Rect::new(
            divider.right(),
            body.y,
            body.width - list_width - 1,
            body.height,
        );
        (list, divider, work)
    } else {
        let (list, rest) = top(body, body.height.saturating_sub(2) / 2);
        let (divider, work) = top(rest, 1);
        (list, divider, work)
    };
    LayoutAreas {
        framed,
        header,
        header_rule,
        plugins,
        divider,
        work,
        status,
    }
}

pub(super) fn top(area: Rect, height: u16) -> (Rect, Rect) {
    let height = height.min(area.height);
    (
        Rect { height, ..area },
        Rect {
            y: area.y.saturating_add(height),
            height: area.height - height,
            ..area
        },
    )
}

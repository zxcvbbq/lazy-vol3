//! Where the header, the plugin list, the divider and the work pane sit.

use ratatui::layout::Rect;

const WIDE_MIN_WIDTH: u16 = 100;

pub struct LayoutAreas {
    pub header: Rect,
    pub plugins: Rect,
    pub divider: Rect,
    pub work: Rect,
    pub status: Rect,
}

pub fn split(area: Rect) -> LayoutAreas {
    let (header, rest) = top(area, 3);
    let (body, status) = top(rest, rest.height.saturating_sub(1));
    let (plugins, divider, work) = if body.width >= WIDE_MIN_WIDTH {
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
        header,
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

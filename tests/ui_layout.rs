use lazy_vol3::ui::layout::split;
use ratatui::layout::Rect;

#[test]
fn wide_layout_places_a_divided_plugin_list_left_and_work_pane_right() {
    let areas = split(Rect::new(3, 2, 120, 40));
    assert!(areas.plugins.width < areas.work.width);
    assert_eq!(areas.divider.width, 1);
    assert_eq!(areas.plugins.right(), areas.divider.x);
    assert_eq!(areas.divider.right(), areas.work.x);
}

#[test]
fn narrow_layout_places_a_horizontal_divider_above_the_work_pane() {
    let frame = Rect::new(3, 2, 60, 24);
    let areas = split(frame);
    assert!(areas.framed);
    assert_eq!(areas.divider.height, 1);
    assert_eq!(areas.divider.x, frame.x + 1);
    assert_eq!(areas.divider.right(), frame.right() - 1);
    assert_eq!(areas.plugins.bottom(), areas.divider.y);
    assert_eq!(areas.divider.bottom(), areas.work.y);
    assert!(areas.work.height > areas.plugins.height);
}

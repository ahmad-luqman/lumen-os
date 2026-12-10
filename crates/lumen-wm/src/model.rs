//! Tests of [`Wm`] as a whole: focus rules, the drag state machine, the
//! grab, the close box, clamping, pausing, the randomized model, and
//! press, pause (or gap), resume, release through each window's
//! [`EventQueue`] by [`deliver`].

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use lumen_gfx::Rect;
use lumen_input::{Button, Buttons};

use crate::geom::{Metrics, Part};
use crate::queue::{Entry, EventQueue, KeyLike, Next};
use crate::route::{PointerEntry, deliver};
use crate::wm::{Delivery, Hit, Interruption, Outcome, Pointer, WindowId, Wm};

const M: Metrics = Metrics { title_h: 4, border: 1, close: 2, close_margin: 0, strip: 3 };
const W: u32 = 40;
const H: u32 = 30;
const L: Buttons = Buttons::LEFT;
const R: Buttons = Buttons::RIGHT;
const NONE: Buttons = Buttons::NONE;
const LB: Button = Button::Left;
const RB: Button = Button::Right;

fn wm() -> Wm {
    Wm::new(W, H, M)
}

fn at(x: i32, y: i32, b: Buttons) -> Pointer {
    Pointer::at(x, y, b)
}

/// Opens a window whose client is `w` by `h` with its frame at (`x`, `y`).
fn open(wm: &mut Wm, x: i32, y: i32, w: u32, h: u32) -> WindowId {
    wm.open("w", w, h, x, y, crate::Focus::Take).0
}

fn frame(wm: &Wm, id: WindowId) -> Rect {
    wm.window(id).expect("open").frame()
}

/// Every pixel in `r` is covered by the outcome's damage.
fn covers(out: &Outcome, r: Rect) -> bool {
    (r.y()..r.bottom()).all(|y| (r.x()..r.right()).all(|x| out.damage.rects().iter().any(|d| d.contains(x, y))))
}

/// Where a moved frame of width `w` lands: [`Wm::move_to`]'s clamp, stated
/// again (`work`: the rows above the panels, `H` with none).
fn clamped(w: u32, work: u32, x: i32, y: i32) -> (i32, i32) {
    let strip = M.strip.min(w) as i32;
    (x.clamp(strip - w as i32, W as i32 - strip), y.clamp(0, (work.saturating_sub(M.title_h)) as i32))
}

#[test]
fn opening_focuses_and_raises_and_ids_count_from_1_never_reused() {
    let mut wm = wm();
    assert_eq!(wm.focused(), None);
    let (a, out) = wm.open("a", 10, 8, 2, 2, crate::Focus::Take);
    assert_eq!(a.get(), 1);
    assert_eq!(out.deliveries, [Delivery::FocusGained(a)]);
    let (b, out) = wm.open("b", 10, 8, 6, 6, crate::Focus::Take);
    assert_eq!(b.get(), 2);
    assert_eq!(out.deliveries, [Delivery::FocusLost(a), Delivery::FocusGained(b)]);
    assert!(covers(&out, frame(&wm, a)) && covers(&out, frame(&wm, b)), "both frames redrawn (focus is drawn)");
    let _ = wm.close(b).expect("open");
    let (c, _) = wm.open("c", 1, 1, 0, 0, crate::Focus::Take);
    assert_eq!(c.get(), 3);
    assert_eq!(wm.windows().iter().map(|w| w.id()).collect::<Vec<_>>(), [a, c]);
    assert_eq!(wm.window(c).expect("open").title(), "c");
}

#[test]
fn ids_name_open_windows_only() {
    let mut wm = wm();
    let a = open(&mut wm, 0, 0, 5, 5);
    let b = open(&mut wm, 10, 0, 5, 5);
    assert_eq!((wm.id(1), wm.id(2), wm.id(3), wm.id(0)), (Some(a), Some(b), None, None));
    let _ = wm.close(a).expect("open");
    assert_eq!(wm.id(1), None);
    // Operations on a window that isn't open say so.
    assert_eq!(wm.close(a), None);
    assert_eq!(wm.focus(a), None);
    assert_eq!(wm.move_to(a, 1, 1), None);
}

#[test]
fn a_click_focuses_and_raises() {
    let mut wm = wm();
    let a = open(&mut wm, 0, 0, 12, 10);
    let b = open(&mut wm, 6, 6, 12, 10);
    // A's client, uncovered by B: (2, 5).
    assert_eq!(wm.hit(2, 5), Hit::Window(a, Part::Client));
    let out = wm.pointer(at(2, 5, L));
    assert_eq!(wm.focused(), Some(a));
    assert_eq!(wm.windows().last().map(|w| w.id()), Some(a));
    let client = wm.client(a).expect("open");
    assert_eq!(
        out.deliveries,
        [
            Delivery::PointerEnter { window: a, x: 2 - client.x(), y: 5 - client.y() },
            Delivery::FocusLost(b),
            Delivery::FocusGained(a),
            Delivery::PointerDown { window: a, x: 2 - client.x(), y: 5 - client.y(), button: LB, buttons: L },
        ]
    );
    assert!(covers(&out, frame(&wm, a)) && covers(&out, frame(&wm, b)));
    // Where they overlap, A is in front now.
    assert_eq!(wm.hit(8, 8), Hit::Window(a, Part::Client));
    // A click on the focused window in front changes nothing to repaint.
    let _ = wm.pointer(at(2, 5, NONE));
    let out = wm.pointer(at(2, 5, L));
    assert!(out.damage.is_empty());
    assert!(matches!(out.deliveries[..], [Delivery::PointerDown { .. }]));
}

#[test]
fn minimizing_hides_and_unfocuses_and_restoring_raises_and_focuses() {
    let mut wm = wm();
    let a = open(&mut wm, 0, 0, 12, 10);
    let b = open(&mut wm, 6, 6, 12, 10);
    let fb = frame(&wm, b);
    let out = wm.minimize(b).expect("open and shown");
    assert!(covers(&out, fb), "its frame is repainted (to what was behind)");
    assert_eq!(out.deliveries, [Delivery::FocusLost(b), Delivery::FocusGained(a)]);
    assert!(wm.window(b).expect("still open").is_minimized());
    assert_eq!(frame(&wm, b), fb, "its place is kept");
    // Not hit: what was behind it shows.
    assert_eq!(wm.hit(8, 8), Hit::Window(a, Part::Client));
    assert_eq!(wm.hit(16, 14), Hit::Desktop);
    // Minimizing again, or restoring a window shown, is refused.
    assert_eq!(wm.minimize(b), None);
    assert_eq!(wm.restore(a), None);
    // Minimizing the last shown window leaves none focused.
    let _ = wm.minimize(a).expect("shown");
    assert_eq!(wm.focused(), None);
    let out = wm.restore(b).expect("minimized");
    assert!(covers(&out, fb));
    assert_eq!(out.deliveries, [Delivery::FocusGained(b)]);
    assert_eq!(wm.focused(), Some(b));
    assert_eq!(wm.hit(16, 14), Hit::Window(b, Part::Client));
    // Focus restores a minimized window, raised and focused.
    let out = wm.focus(a).expect("open");
    assert!(!wm.window(a).expect("open").is_minimized());
    assert_eq!(out.deliveries, [Delivery::FocusLost(b), Delivery::FocusGained(a)]);
    assert_eq!(wm.windows().last().map(|w| w.id()), Some(a));
    // A window closed is neither minimized nor restored.
    let _ = wm.close(a).expect("open");
    assert_eq!((wm.minimize(a), wm.restore(a)), (None, None));
}

#[test]
fn a_click_on_the_minimize_box_minimizes_and_a_release_elsewhere_doesnt() {
    let mut wm = wm();
    let a = open(&mut wm, 0, 0, 12, 10);
    let b = open(&mut wm, 14, 2, 12, 10);
    let mb = M.minimize_box(&frame(&wm, a));
    assert!(!mb.is_empty());
    assert_eq!(wm.hit(mb.x(), mb.y()), Hit::Window(a, Part::MinimizeBox));
    // Pressed on it, released off it: nothing (but the press focused it).
    let _ = wm.pointer(at(mb.x(), mb.y(), L));
    assert_eq!(wm.focused(), Some(a));
    let out = wm.pointer(at(30, 25, NONE));
    assert!(!wm.window(a).expect("open").is_minimized());
    assert!(out.deliveries.is_empty());
    // Pressed and released on it: minimized, B focused.
    let _ = wm.pointer(at(mb.x(), mb.y(), L));
    let out = wm.pointer(at(mb.x(), mb.y(), NONE));
    assert!(wm.window(a).expect("open").is_minimized());
    assert_eq!(out.deliveries, [Delivery::FocusLost(a), Delivery::FocusGained(b)]);
    // A right press on it does nothing until the buttons are up.
    let mb = M.minimize_box(&frame(&wm, b));
    let _ = wm.pointer(at(mb.x(), mb.y(), R));
    let _ = wm.pointer(at(mb.x(), mb.y(), NONE));
    assert!(!wm.window(b).expect("open").is_minimized());
}

#[test]
fn a_panel_is_in_front_never_focused_and_a_press_on_it_grabs_without_focusing() {
    let mut wm = wm();
    let a = open(&mut wm, 0, 0, 12, 10);
    let (p, out) = wm.open_panel("panel", 4);
    assert!(out.deliveries.is_empty(), "the focus doesn't move");
    assert_eq!(wm.focused(), Some(a));
    let w = wm.window(p).expect("open");
    assert!(w.is_panel() && !w.is_minimized());
    // Frameless: its frame is its client area, all of it client.
    assert_eq!(wm.client(p), Some(Rect::new(0, 26, W, 4)));
    assert_eq!(wm.hit(0, 26), Hit::Window(p, Part::Client));
    assert_eq!(wm.hit(39, 29), Hit::Window(p, Part::Client));
    // Windows opened or raised later stay behind it.
    let b = open(&mut wm, 6, 20, 12, 10);
    assert_eq!(wm.windows().last().map(|w| w.id()), Some(p));
    let _ = wm.focus(a).expect("open");
    assert_eq!(wm.windows().last().map(|w| w.id()), Some(p));
    assert_eq!(wm.focused(), Some(a));
    // It is never focused, minimized or restored.
    assert_eq!((wm.focus(p), wm.minimize(p), wm.restore(p)), (None, None, None));
    // A press on it is its grab; the focus stays.
    let out = wm.pointer(at(3, 27, L));
    assert_eq!(
        out.deliveries,
        [
            Delivery::PointerEnter { window: p, x: 3, y: 1 },
            Delivery::PointerDown { window: p, x: 3, y: 1, button: LB, buttons: L },
        ]
    );
    assert!(out.damage.is_empty());
    assert_eq!(wm.focused(), Some(a));
    assert_eq!(wm.grabbing(), Some(p));
    let out = wm.pointer(at(3, 27, NONE));
    assert_eq!(out.deliveries, [Delivery::PointerUp { window: p, x: 3, y: 1, button: LB, buttons: NONE }]);
    // A pause or gap during its grab tells it (it isn't the focused one).
    let _ = wm.pointer(at(3, 27, L));
    let out = wm.interrupt(Interruption::Gap);
    assert_eq!(out.deliveries, [Delivery::Lost(a), Delivery::Lost(p), Delivery::PointerLeave(p)]);
    assert_eq!(wm.grabbing(), None);
    let _ = (b, wm.pointer(at(3, 27, NONE)));
    // It is docked: never moved.
    assert_eq!(wm.move_to(p, 0, 0), None);
    assert_eq!(frame(&wm, p), Rect::new(0, 26, W, 4));
}

#[test]
fn a_key_gap_leaves_a_panels_grab_alone() {
    // A press on the taskbar, then a key gap (keys lost: the panel has
    // none): the focused window is told `Lost`, the panel's grab goes on
    // and its release is delivered, so the click isn't lost.
    let mut wm = wm();
    let a = open(&mut wm, 0, 0, 12, 10);
    let (p, _) = wm.open_panel("panel", 4);
    let _ = wm.pointer(at(3, 27, L));
    assert_eq!(wm.grabbing(), Some(p));
    let out = wm.interrupt(Interruption::KeyGap);
    assert_eq!(out.deliveries, [Delivery::Lost(a)]);
    assert_eq!(wm.grabbing(), Some(p));
    let out = wm.pointer(at(3, 27, NONE));
    assert_eq!(out.deliveries, [Delivery::PointerUp { window: p, x: 3, y: 1, button: LB, buttons: NONE }]);
}

#[test]
fn a_panel_opened_later_moves_the_windows_under_its_rows_above_them() {
    let mut wm = wm();
    let low = open(&mut wm, 2, 25, 10, 4);
    let high = open(&mut wm, 2, 2, 10, 4);
    let (was_low, was_high) = (frame(&wm, low), frame(&wm, high));
    assert_eq!(was_low.y(), 25);
    let (_, out) = wm.open_panel("panel", 4);
    // Its title bar's last row just above the panel (row 26).
    let now = frame(&wm, low);
    assert_eq!((now.x(), now.y(), now.w(), now.h()), (2, 26 - M.title_h as i32, was_low.w(), was_low.h()));
    assert_eq!(frame(&wm, high), was_high, "a window above the rows stays");
    assert!(covers(&out, was_low) && covers(&out, now), "its old and new places repainted");
    assert!(covers(&out, Rect::new(0, 26, W, 4)));
    assert!(out.deliveries.is_empty());
}

#[test]
fn a_panel_taller_than_the_screen_is_cut_to_it() {
    let mut wm = wm();
    let (p, _) = wm.open_panel("panel", H + 10);
    assert_eq!(frame(&wm, p), Rect::new(0, 0, W, H));
    assert_eq!(wm.work_height(), 0);
}

#[test]
fn minimizing_ends_a_grab_and_a_drag_on_it() {
    let mut wm = wm();
    let _a = open(&mut wm, 0, 0, 12, 10);
    let b = open(&mut wm, 14, 2, 12, 10);
    let c = wm.client(b).expect("open");
    let _ = wm.pointer(at(c.x(), c.y(), L));
    assert_eq!(wm.grabbing(), Some(b));
    let _ = wm.minimize(b).expect("shown");
    assert_eq!(wm.grabbing(), None, "a grab on a window minimized ends");
    let out = wm.pointer(at(c.x(), c.y(), NONE));
    assert!(!out.deliveries.iter().any(|d| matches!(*d, Delivery::PointerUp { window, .. } if window == b)));
    let _ = wm.restore(b).expect("minimized");
    let f = frame(&wm, b);
    let tb = wm.metrics().title_bar(&f);
    let _ = wm.pointer(at(tb.x() + 1, tb.y() + 1, L));
    assert_eq!(wm.dragging(), Some(b));
    let _ = wm.minimize(b).expect("shown");
    assert_eq!(wm.dragging(), None, "a drag of a window minimized ends");
    let _ = wm.pointer(at(tb.x() + 5, tb.y() + 5, L));
    assert_eq!(frame(&wm, b), f, "a minimized window isn't moved");
}

#[test]
fn windows_keep_their_title_bar_above_a_panel() {
    let mut wm = wm();
    let _ = wm.open_panel("panel", 4);
    assert_eq!(wm.work_height(), 26);
    // Opened or moved as low as possible: the title bar's last row is
    // just above the panel.
    let a = open(&mut wm, 0, 29, 12, 10);
    assert_eq!(frame(&wm, a).y(), 26 - M.title_h as i32);
    let _ = wm.move_to(a, 0, 100).expect("open");
    assert_eq!(frame(&wm, a).y(), 22);
    // Dragged down by its title bar: the same.
    let _ = wm.pointer(at(2, 23, L));
    let _ = wm.pointer(at(2, 29, L));
    assert_eq!(frame(&wm, a).y(), 22);
}

#[test]
fn a_right_or_middle_press_on_a_client_grabs_too() {
    for b in [RB, Button::Middle] {
        let mut wm = wm();
        let a = open(&mut wm, 10, 10, 10, 8);
        let c = wm.client(a).expect("open");
        assert_eq!(
            wm.pointer(at(c.x() + 2, c.y() + 1, b.into())).deliveries,
            [
                Delivery::PointerEnter { window: a, x: 2, y: 1 },
                Delivery::PointerDown { window: a, x: 2, y: 1, button: b, buttons: b.into() },
            ]
        );
        assert_eq!(wm.grabbing(), Some(a));
        assert_eq!(
            wm.pointer(at(c.x() + 2, c.y() + 1, NONE)).deliveries,
            [Delivery::PointerUp { window: a, x: 2, y: 1, button: b, buttons: NONE }]
        );
    }
}

#[test]
fn focus_raises_from_outside_the_pointer_too() {
    let mut wm = wm();
    let a = open(&mut wm, 0, 0, 12, 10);
    let b = open(&mut wm, 6, 6, 12, 10);
    let out = wm.focus(a).expect("open");
    assert_eq!(
        (wm.focused(), out.deliveries),
        (Some(a), alloc::vec![Delivery::FocusLost(b), Delivery::FocusGained(a)])
    );
    assert_eq!(wm.focus(a), Some(Outcome::default()));
}

#[test]
fn closing_the_focused_window_focuses_the_next_one_down() {
    let mut wm = wm();
    let a = open(&mut wm, 0, 0, 5, 5);
    let b = open(&mut wm, 10, 0, 5, 5);
    let c = open(&mut wm, 20, 0, 5, 5);
    // Closing one that isn't focused keeps the focus.
    let out = wm.close(b).expect("open");
    assert_eq!((wm.focused(), &out.deliveries[..]), (Some(c), &[][..]));
    let out = wm.close(c).expect("open");
    assert_eq!(wm.focused(), Some(a));
    assert_eq!(out.deliveries, [Delivery::FocusGained(a)]);
    assert!(covers(&out, frame(&wm, a)));
    let out = wm.close(a).expect("open");
    assert_eq!((wm.focused(), out.deliveries.len()), (None, 0));
}

#[test]
fn a_drag_moves_the_window_by_the_pointers_moves() {
    let mut wm = wm();
    let a = open(&mut wm, 5, 5, 10, 8);
    let f = frame(&wm, a);
    // Press on the title bar at (7, 6), move by (+6, +3), release.
    assert_eq!(wm.hit(7, 6), Hit::Window(a, Part::TitleBar));
    let out = wm.pointer(at(7, 6, L));
    assert_eq!(wm.dragging(), Some(a));
    assert!(out.deliveries.is_empty(), "nothing goes to the window: {:?}", out.deliveries);
    let out = wm.pointer(at(13, 9, L));
    let moved = Rect::new(11, 8, f.w(), f.h());
    assert_eq!(frame(&wm, a), moved);
    assert!(covers(&out, f) && covers(&out, moved), "old and new frames");
    let out = wm.pointer(at(13, 9, NONE));
    assert_eq!(wm.dragging(), None);
    assert!(out.damage.is_empty() && out.deliveries.is_empty());
    // A move with nothing held moves nothing.
    let _ = wm.pointer(at(30, 20, NONE));
    assert_eq!(frame(&wm, a), moved);
}

#[test]
fn another_buttons_click_during_a_drag_doesnt_end_it() {
    let mut wm = wm();
    let a = open(&mut wm, 5, 5, 10, 8);
    let _ = wm.pointer(at(7, 6, L));
    assert_eq!(wm.pointer(at(7, 6, L.with(R))), Outcome::default());
    assert_eq!(wm.pointer(at(7, 6, L)), Outcome::default());
    assert_eq!(wm.dragging(), Some(a));
    let _ = wm.pointer(at(10, 8, L));
    assert_eq!((frame(&wm, a).x(), frame(&wm, a).y()), (8, 7));
}

#[test]
fn a_drag_is_clamped_to_keep_a_strip_of_the_title_bar_on_screen() {
    let mut wm = wm();
    let a = open(&mut wm, 5, 5, 10, 8); // frame 12 x 13
    let f = frame(&wm, a);
    for (to, want) in [
        ((-100, 5), (3 - 12, 5)), // left: 3 pixels stay on the screen
        ((100, 5), (40 - 3, 5)),  // right
        ((5, -100), (5, 0)),      // top: the title bar's top row stays on
        ((5, 100), (5, 30 - 4)),  // bottom: the whole title bar stays on
        ((-100, 100), (-9, 26)),
    ] {
        let _ = wm.move_to(a, to.0, to.1).expect("open");
        assert_eq!((frame(&wm, a).x(), frame(&wm, a).y()), want, "move to {to:?}");
        assert_eq!((frame(&wm, a).w(), frame(&wm, a).h()), (f.w(), f.h()));
    }
    // Opening off the screen is clamped the same way, also at the
    // coordinate limits (by the whole width, before it could be shortened).
    for (x, want_x) in [(1000, 37), (i32::MAX, 37), (i32::MIN, 3 - 12)] {
        let b = open(&mut wm, x, -50, 10, 8);
        assert_eq!((frame(&wm, b).x(), frame(&wm, b).y()), (want_x, 0), "open at x {x}");
        let t = wm.metrics().title_bar(&frame(&wm, b));
        assert!(t.clip(W, H).is_some_and(|on| on.w() >= M.strip), "a strip of the title bar on screen");
    }
}

#[test]
fn a_window_narrower_than_the_strip_stays_whole_on_screen() {
    let mut wm = wm();
    let a = open(&mut wm, 5, 5, 0, 3); // frame 2 wide, under the strip of 3
    assert_eq!(frame(&wm, a).w(), 2);
    let _ = wm.move_to(a, -100, 5).expect("open");
    assert_eq!(frame(&wm, a).x(), 0);
    let _ = wm.move_to(a, 100, 5).expect("open");
    assert_eq!(frame(&wm, a).x(), W as i32 - 2);
}

#[test]
fn releasing_the_left_button_ends_a_drag_even_with_another_held() {
    let mut wm = wm();
    let a = open(&mut wm, 5, 5, 10, 8);
    let b = open(&mut wm, 25, 15, 8, 8);
    let _ = wm.focus(a).expect("open");
    // Left on A's title bar, right pressed too, left released.
    let _ = wm.pointer(at(7, 6, L));
    assert_eq!(wm.pointer(at(9, 7, L.with(R))).deliveries, []);
    let moved = frame(&wm, a);
    assert_eq!(wm.pointer(at(9, 7, R)), Outcome::default());
    assert_eq!(wm.dragging(), None);
    // Moves with only the right button held move nothing, even over B's
    // client; its release returns to idle and hovers B.
    let bc = wm.client(b).expect("open");
    assert_eq!(wm.pointer(at(bc.x() + 1, bc.y() + 1, R)), Outcome::default());
    assert_eq!(
        wm.pointer(at(bc.x() + 1, bc.y() + 1, NONE)).deliveries,
        [Delivery::PointerEnter { window: b, x: 1, y: 1 }]
    );
    assert_eq!(frame(&wm, a), moved);
    // Then a press on B's client is B's.
    assert!(wm.pointer(at(bc.x() + 1, bc.y() + 1, L)).deliveries.contains(&Delivery::PointerDown {
        window: b,
        x: 1,
        y: 1,
        button: LB,
        buttons: L
    }));
}

#[test]
fn closing_a_window_mid_drag_ends_the_drag() {
    let mut wm = wm();
    let a = open(&mut wm, 5, 5, 10, 8);
    let _ = wm.pointer(at(7, 6, L));
    assert_eq!(wm.dragging(), Some(a));
    let _ = wm.close(a).expect("open");
    assert_eq!(wm.dragging(), None);
    assert_eq!(wm.pointer(at(20, 20, L)), Outcome::default());
}

#[test]
fn a_grab_lasts_until_its_last_button_is_released() {
    let mut wm = wm();
    let a = open(&mut wm, 5, 5, 10, 8);
    let b = open(&mut wm, 25, 15, 8, 8);
    let _ = wm.focus(a).expect("open");
    let c = wm.client(a).expect("open");
    let bc = wm.client(b).expect("open");
    let _ = wm.pointer(at(c.x(), c.y(), L));
    let _ = wm.pointer(at(c.x(), c.y(), L.with(R)));
    // Left released: A is told, and still holds the grab (it was told of
    // the right press, so it must be told of its release too).
    assert_eq!(
        wm.pointer(at(c.x(), c.y(), R)).deliveries,
        [Delivery::PointerUp { window: a, x: 0, y: 0, button: LB, buttons: R }]
    );
    assert_eq!(wm.grabbing(), Some(a));
    // A move over B's client with the right button held is A's.
    let (dx, dy) = (bc.x() - c.x(), bc.y() - c.y());
    assert_eq!(
        wm.pointer(at(bc.x(), bc.y(), R)).deliveries,
        [Delivery::PointerMove { window: a, x: dx, y: dy, buttons: R }]
    );
    assert_eq!(
        wm.pointer(at(bc.x(), bc.y(), NONE)).deliveries,
        [
            Delivery::PointerUp { window: a, x: dx, y: dy, button: RB, buttons: NONE },
            Delivery::PointerLeave(a),
            Delivery::PointerEnter { window: b, x: 0, y: 0 },
        ]
    );
    assert_eq!(wm.grabbing(), None);
}

#[test]
fn a_grab_ends_when_its_window_loses_the_focus() {
    let mut wm = wm();
    let mut o = Owners::default();
    let a = open(&mut wm, 0, 0, 10, 8);
    let b = open(&mut wm, 25, 15, 8, 8);
    let _ = wm.focus(a).expect("open");
    let c = wm.client(a).expect("open");
    o.deliver(&wm.pointer(at(c.x() + 1, c.y() + 1, L)));
    // The taskbar focuses B while A still holds the grab.
    let out = wm.focus(b).expect("open");
    assert_eq!(out.deliveries, [Delivery::FocusLost(a), Delivery::FocusGained(b)]);
    assert_eq!((wm.grabbing(), wm.counts().grab_ends), (None, 1));
    o.deliver(&out);
    // Nothing more reaches A: not the moves, not the release.
    for p in [at(c.x() + 3, c.y() + 2, L), at(c.x() + 3, c.y() + 2, L.with(R)), at(c.x() + 3, c.y() + 2, NONE)] {
        assert_eq!(wm.pointer(p), Outcome::default());
    }
    o.read();
    assert_eq!(o.holding(), []);
    assert_eq!(o.strays(), (0, 0), "no release reached A after FocusLost");
}

#[test]
fn a_release_outside_the_screen_ends_the_drag_clamped() {
    let mut wm = wm();
    let a = open(&mut wm, 5, 5, 10, 8);
    let _ = wm.pointer(at(7, 6, L));
    let _ = wm.pointer(at(-500, -500, NONE));
    assert_eq!(wm.dragging(), None);
    assert_eq!((frame(&wm, a).x(), frame(&wm, a).y()), (-9, 0));
    // The next press there is on the desktop.
    let out = wm.pointer(at(30, 25, L));
    assert!(out.deliveries.is_empty() && out.damage.is_empty());
}

#[test]
fn a_press_that_starts_outside_any_window_does_nothing_until_released() {
    let mut wm = wm();
    let a = open(&mut wm, 10, 10, 10, 8);
    let f = frame(&wm, a);
    // Press on the desktop, drag over the window's title bar and client.
    let out = wm.pointer(at(1, 1, L));
    assert_eq!(out, Outcome::default());
    for p in [(12, 11), (14, 16), (16, 18)] {
        assert_eq!(wm.pointer(at(p.0, p.1, L)), Outcome::default());
    }
    // A second button there does nothing either; releasing over A's client hovers A.
    assert_eq!(wm.pointer(at(14, 16, L.with(R))), Outcome::default());
    assert_eq!(
        wm.pointer(at(14, 16, NONE)).deliveries,
        [Delivery::PointerEnter { window: a, x: 14 - wm.client(a).unwrap().x(), y: 16 - wm.client(a).unwrap().y() }]
    );
    assert_eq!(frame(&wm, a), f);
    // Released: a press on the client is the window's again.
    assert!(matches!(wm.pointer(at(14, 16, L)).deliveries[..], [Delivery::PointerDown { .. }]));
}

#[test]
fn the_grab_follows_the_pointer_out_of_the_window() {
    let mut wm = wm();
    let a = open(&mut wm, 10, 10, 10, 8);
    let c = wm.client(a).expect("open");
    let _ = wm.pointer(at(c.x() + 1, c.y() + 1, L));
    assert_eq!(wm.grabbing(), Some(a));
    // Out of the window and off the screen: client coordinates go
    // negative; the second button goes to the grab too.
    let out = wm.pointer(at(2, 3, L));
    assert_eq!(out.deliveries, [Delivery::PointerMove { window: a, x: 2 - c.x(), y: 3 - c.y(), buttons: L }]);
    let out = wm.pointer(at(-7, 3, L.with(R)));
    assert_eq!(
        out.deliveries,
        [
            Delivery::PointerMove { window: a, x: -7 - c.x(), y: 3 - c.y(), buttons: L },
            Delivery::PointerDown { window: a, x: -7 - c.x(), y: 3 - c.y(), button: RB, buttons: L.with(R) },
        ]
    );
    let out = wm.pointer(at(-7, 3, R));
    assert_eq!(
        out.deliveries,
        [Delivery::PointerUp { window: a, x: -7 - c.x(), y: 3 - c.y(), button: LB, buttons: R }]
    );
    assert_eq!(wm.grabbing(), Some(a));
    let out = wm.pointer(at(-7, 3, NONE));
    assert_eq!(
        out.deliveries,
        [
            Delivery::PointerUp { window: a, x: -7 - c.x(), y: 3 - c.y(), button: RB, buttons: NONE },
            Delivery::PointerLeave(a),
        ]
    );
    assert_eq!(wm.grabbing(), None);
    // Moves with nothing held hover the window under the pointer (W3).
    assert_eq!(
        wm.pointer(at(c.x() + 2, c.y() + 2, NONE)).deliveries,
        [Delivery::PointerEnter { window: a, x: 2, y: 2 }]
    );
    assert_eq!(
        wm.pointer(at(c.x() + 3, c.y() + 2, NONE)).deliveries,
        [Delivery::PointerMove { window: a, x: 3, y: 2, buttons: NONE }]
    );
}

#[test]
fn a_grab_whose_window_closes_ends() {
    let mut wm = wm();
    let a = open(&mut wm, 10, 10, 10, 8);
    let c = wm.client(a).expect("open");
    let _ = wm.pointer(at(c.x(), c.y(), L));
    let _ = wm.close(a).expect("open");
    assert_eq!((wm.grabbing(), wm.counts().grab_ends), (None, 1));
    assert_eq!(wm.pointer(at(1, 1, L)), Outcome::default());
    assert_eq!(wm.pointer(at(1, 1, NONE)), Outcome::default());
}

#[test]
fn the_close_box_clicks_on_a_left_release_over_it() {
    let mut wm = wm();
    let a = open(&mut wm, 10, 10, 10, 8);
    let b = wm.metrics().close_box(&frame(&wm, a));
    let (x, y) = (b.x(), b.y());
    assert_eq!(wm.hit(x, y), Hit::Window(a, Part::CloseBox));
    let _ = wm.pointer(at(x, y, L));
    assert_eq!(wm.pointer(at(x + 1, y + 1, NONE)).deliveries, [Delivery::Close(a)]);
    // Pressed on it, released elsewhere: no click.
    let _ = wm.pointer(at(x, y, L));
    assert!(wm.pointer(at(x - 5, y, NONE)).deliveries.is_empty());
    // The right button on it: no click, even with a left click on it
    // while the right is down.
    let _ = wm.pointer(at(x, y, R));
    assert!(wm.pointer(at(x, y, NONE)).deliveries.is_empty());
    let _ = wm.pointer(at(x, y, R));
    let _ = wm.pointer(at(x, y, R.with(L)));
    assert_eq!(wm.pointer(at(x, y, R)), Outcome::default());
    assert_eq!(wm.pointer(at(x, y, NONE)), Outcome::default());
    // Another button clicked while the left is down on it is ignored: the
    // left release still clicks.
    let _ = wm.pointer(at(x, y, L));
    assert_eq!(wm.pointer(at(x, y, L.with(R))), Outcome::default());
    assert_eq!(wm.pointer(at(x, y, L)), Outcome::default());
    assert_eq!(wm.pointer(at(x, y, NONE)).deliveries, [Delivery::Close(a)]);
    // The window manager doesn't close it: the owner does.
    assert!(wm.window(a).is_some());
}

#[test]
fn a_press_on_a_border_focuses_and_raises_and_nothing_more() {
    let mut wm = wm();
    let a = open(&mut wm, 10, 10, 10, 8);
    let b = open(&mut wm, 30, 20, 4, 4);
    let f = frame(&wm, a);
    let (x, y) = (f.x(), f.bottom() - 1);
    assert_eq!(wm.hit(x, y), Hit::Window(a, Part::Border));
    let out = wm.pointer(at(x, y, L));
    assert_eq!(wm.focused(), Some(a));
    assert_eq!(wm.windows().iter().map(|w| w.id()).collect::<Vec<_>>(), [b, a], "raised");
    assert_eq!(out.deliveries, [Delivery::FocusLost(b), Delivery::FocusGained(a)]);
    assert_eq!(wm.pointer(at(x + 3, y, L)), Outcome::default());
    assert_eq!(frame(&wm, a), f);
}

#[test]
fn tablet_positions_are_converted_saturating() {
    let s = lumen_input::PointerState { x: 12, y: usize::MAX, buttons: R, ..Default::default() };
    let p = Pointer::from_state(&s, true);
    assert_eq!((p.x, p.y, p.buttons, p.after_overrun), (12, i32::MAX, R, true));
}

#[test]
fn a_read_frame_carries_its_gap_either_way() {
    // `Pointer::from_read`: the frame's state, and `after_overrun` set when
    // the reader fell behind the ring or the frame says frames were lost
    // at the device (all four combinations).
    use lumen_input::{PointerEvent, PointerState, Read, Ring};
    let state = PointerState { x: 7, y: 9, buttons: Buttons::LEFT, ..Default::default() };
    let mut ring = Ring::<PointerEvent, 2>::new();
    let seq = ring.push(PointerEvent { state, after_overrun: false });
    for (lost_before, marked, gap) in [(0, false, false), (0, true, true), (3, false, true), (3, true, true)] {
        let read = Read { seq, lost_before, event: PointerEvent { state, after_overrun: marked } };
        let p = Pointer::from_read(&read);
        assert_eq!((p.x, p.y, p.buttons, p.after_overrun), (7, 9, L, gap), "{lost_before} {marked}");
    }
}

/// No keys in these tests (the window manager deals in pointer events).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NoKey;

impl KeyLike for NoKey {
    type Code = ();
    fn code(&self) {}
    fn is_press(&self) -> bool {
        true
    }
}

/// The windows' side: each window's queue, and the buttons its owner
/// thinks are held after reading everything.
#[derive(Default)]
struct Owners {
    queues: BTreeMap<WindowId, EventQueue<NoKey, ()>>,
    held: BTreeMap<WindowId, Buttons>,
    hovered: BTreeMap<WindowId, bool>,
}

impl Owners {
    /// What the compositor does with an outcome: each delivery onto its
    /// window's queue.
    fn deliver(&mut self, out: &Outcome) {
        for d in &out.deliveries {
            let _ = deliver(self.queues.entry(d.window()).or_default(), d, lumen_input::Mods::NONE, 0);
        }
    }

    /// Forgets the owners of windows that are gone.
    fn keep(&mut self, wm: &Wm) {
        self.queues.retain(|w, _| wm.window(*w).is_some());
        self.held.retain(|w, _| wm.window(*w).is_some());
        self.hovered.retain(|w, _| wm.window(*w).is_some());
    }

    /// Each owner reads its whole queue.
    fn read(&mut self) {
        for (w, q) in &mut self.queues {
            let held = self.held.entry(*w).or_default();
            let hovered = self.hovered.entry(*w).or_default();
            while let Some(n) = q.next_event() {
                match n {
                    Next::Lost | Next::Focus(false) => *held = NONE,
                    Next::Event(Entry::Pointer(PointerEntry::Down { button, .. })) => *held = held.with(button.into()),
                    Next::Event(Entry::Pointer(PointerEntry::Up { button, .. })) => *held = held.without(button.into()),
                    Next::Event(Entry::Pointer(PointerEntry::Enter { .. })) => {
                        assert!(!*hovered, "double PointerEnter for {w:?}");
                        *hovered = true;
                    }
                    Next::Event(Entry::Pointer(PointerEntry::Leave)) => {
                        assert!(*hovered, "unpaired PointerLeave for {w:?}");
                        *hovered = false;
                    }
                    Next::Event(Entry::Pointer(PointerEntry::Move { buttons, .. })) => {
                        if buttons.is_empty() {
                            assert!(*hovered, "ungrabbed PointerMove outside hover for {w:?}");
                        }
                    }
                    Next::Focus(true) | Next::Close => {}
                    Next::FocusState { .. } => unreachable!("ordinary model queues"),
                    Next::Event(Entry::Key(_) | Entry::Request(())) => unreachable!("no keys or requests here"),
                }
            }
        }
    }

    fn holding(&self) -> Vec<(WindowId, Buttons)> {
        self.held.iter().filter(|(_, b)| !b.is_empty()).map(|(w, b)| (*w, *b)).collect()
    }

    /// Strays over every queue: (forgotten, never pressed).
    fn strays(&self) -> (u64, u64) {
        self.queues
            .values()
            .map(|q| q.counts())
            .fold((0, 0), |(f, u), c| (f + c.stray_forgotten, u + c.stray_unpressed))
    }
}

/// Press on a client, interrupt (the owner releases everything at once),
/// then (after resuming, for a pause, with both buttons still held at the
/// cut) release: no window is left holding a button, and the window works
/// as before.
fn press_interrupt_release(interrupt: impl Fn(&mut Wm, WindowId) -> Outcome, resume: bool) {
    let mut wm = wm();
    let mut o = Owners::default();
    let a = open(&mut wm, 10, 10, 10, 8);
    let c = wm.client(a).expect("open");
    o.deliver(&wm.pointer(at(c.x() + 1, c.y() + 1, L.with(R))));
    o.read();
    assert_eq!(o.holding(), [(a, L.with(R))], "the press reached the owner");
    o.deliver(&interrupt(&mut wm, a));
    o.read();
    assert_eq!(o.holding(), [], "the interruption released the owner's buttons");
    if resume {
        assert_eq!(wm.resume(L.with(R)).deliveries, [Delivery::FocusGained(a)]);
    }
    let out = wm.pointer(at(c.x() + 3, c.y() + 1, L));
    assert_eq!(out.deliveries, []);
    o.deliver(&out);
    let out = wm.pointer(at(c.x() + 3, c.y() + 1, NONE));
    assert_eq!(out.deliveries, [Delivery::PointerEnter { window: a, x: 3, y: 1 }]);
    o.deliver(&out);
    assert_eq!(wm.grabbing(), None);
    o.deliver(&wm.pointer(at(c.x() + 1, c.y() + 1, L)));
    o.read();
    assert_eq!(o.holding(), [(a, L)]);
    assert_eq!(o.strays(), (0, 0));
}

#[test]
fn press_pause_resume_release_leaves_no_button_held() {
    press_interrupt_release(
        |wm, a| {
            let out = wm.interrupt(Interruption::Pause);
            assert_eq!(out.deliveries, [Delivery::FocusLost(a), Delivery::PointerLeave(a)]);
            out
        },
        true,
    );
}

#[test]
fn press_gap_release_leaves_no_button_held() {
    press_interrupt_release(
        |wm, a| {
            let out = wm.interrupt(Interruption::Gap);
            assert_eq!(out.deliveries, [Delivery::Lost(a), Delivery::PointerLeave(a)]);
            out
        },
        false,
    );
}

#[test]
fn press_then_an_event_after_an_overrun_leaves_no_button_held() {
    // The gap is the next event's `after_overrun`, at the same place with
    // the same buttons: the grabbing window is told it lost its events, and
    // the grab ends.
    press_interrupt_release(
        |wm, a| {
            let c = wm.client(a).expect("open");
            let out = wm.pointer(Pointer { after_overrun: true, ..at(c.x() + 1, c.y() + 1, L.with(R)) });
            assert_eq!(out.deliveries, [Delivery::Lost(a), Delivery::PointerLeave(a)]);
            assert_eq!(wm.grabbing(), None);
            out
        },
        false,
    );
}

#[test]
fn the_first_click_after_a_resume_or_a_gap_is_a_click() {
    for gap in [false, true] {
        let mut wm = wm();
        let a = open(&mut wm, 10, 10, 10, 8);
        let c = wm.client(a).expect("open");
        if gap {
            assert_eq!(wm.interrupt(Interruption::Gap).deliveries, [Delivery::Lost(a)]);
        } else {
            let _ = wm.interrupt(Interruption::Pause);
            let _ = wm.resume(NONE);
        }
        // A press with no move first, as the harness's click sends it.
        assert_eq!(
            wm.pointer(at(c.x() + 1, c.y() + 1, L)).deliveries,
            [
                Delivery::PointerEnter { window: a, x: 1, y: 1 },
                Delivery::PointerDown { window: a, x: 1, y: 1, button: LB, buttons: L },
            ],
            "gap {gap}"
        );
        assert_eq!(wm.counts().ignored_presses, 0);
    }
}

#[test]
fn a_button_held_at_the_resume_is_ignored_until_every_button_is_up() {
    // Pressed in a terminal while the desktop was paused and still held at
    // the cut, over a window's client and then its title bar: neither a
    // press nor a drag, and another press meanwhile is counted.
    for (x, y) in [(15, 18), (12, 11)] {
        let mut wm = wm();
        let a = open(&mut wm, 10, 10, 10, 8);
        let f = frame(&wm, a);
        let _ = wm.interrupt(Interruption::Pause);
        let _ = wm.resume(L);
        assert_eq!(wm.pointer(at(x, y, L)), Outcome::default(), "({x}, {y})");
        assert_eq!(wm.pointer(at(x + 4, y + 2, L.with(R))), Outcome::default());
        assert_eq!(wm.counts().ignored_presses, 1);
        assert_eq!(wm.pointer(at(x + 4, y + 2, R)), Outcome::default());
        let rel = wm.pointer(at(x + 4, y + 2, NONE));
        assert!(rel.deliveries.iter().all(|d| matches!(d, Delivery::PointerEnter { .. })));
        assert_eq!(frame(&wm, a), f);
        let click = wm.pointer(at(15, 18, L));
        assert!(click.deliveries.iter().any(|d| matches!(d, Delivery::PointerDown { window, .. } if *window == a)));
    }
}

#[test]
fn while_paused_focus_changes_wait_for_the_resume() {
    let mut wm = wm();
    let a = open(&mut wm, 10, 10, 10, 8);
    assert_eq!(wm.interrupt(Interruption::Pause).deliveries, [Delivery::FocusLost(a)]);
    assert!(wm.is_paused());
    // A second pause, and a gap meanwhile, tell nobody anything.
    assert_eq!(wm.interrupt(Interruption::Pause), Outcome::default());
    assert_eq!(wm.interrupt(Interruption::Gap), Outcome::default());
    // Closing the focused window and opening another: damage, no focus
    // deliveries; pointer events are ignored.
    let out = wm.close(a).expect("open");
    assert!(out.deliveries.is_empty() && !out.damage.is_empty());
    let (b, out) = wm.open("b", 5, 5, 0, 0, crate::Focus::Take);
    assert!(out.deliveries.is_empty() && !out.damage.is_empty());
    let c = wm.client(b).expect("open");
    assert_eq!(wm.pointer(at(c.x(), c.y(), L)), Outcome::default());
    assert_eq!(wm.focused(), Some(b));
    // The resume tells the window focused now, once.
    assert_eq!(wm.resume(NONE).deliveries, [Delivery::FocusGained(b)]);
    assert!(!wm.is_paused());
    assert_eq!(wm.resume(NONE), Outcome::default(), "a resume without a pause");
}

#[test]
fn a_key_gap_ends_a_grab_and_leaves_a_drag() {
    // A grab: the focused window is told, the grab ends, its buttons are
    // ignored until up (not counted as presses after an interruption).
    let mut wm = wm();
    let a = open(&mut wm, 10, 10, 10, 8);
    let c = wm.client(a).expect("open");
    let _ = wm.pointer(at(c.x(), c.y(), L));
    assert_eq!(wm.interrupt(Interruption::KeyGap).deliveries, [Delivery::Lost(a)]);
    assert_eq!((wm.grabbing(), wm.counts().grab_ends), (None, 1));
    assert_eq!(wm.pointer(at(c.x() + 2, c.y(), L.with(R))), Outcome::default());
    assert_eq!(wm.pointer(at(c.x() + 2, c.y(), NONE)), Outcome::default());
    assert_eq!(wm.counts().ignored_presses, 0);
    assert!(matches!(
        wm.pointer(at(c.x(), c.y(), L)).deliveries[..],
        [Delivery::PointerMove { .. }, Delivery::PointerDown { .. }]
    ));
    // A drag: told too, and the drag goes on.
    let mut wm = Wm::new(W, H, M);
    let a = open(&mut wm, 5, 5, 10, 8);
    let _ = wm.pointer(at(7, 6, L));
    assert_eq!(wm.interrupt(Interruption::KeyGap).deliveries, [Delivery::Lost(a)]);
    assert_eq!((wm.dragging(), wm.counts().grab_ends), (Some(a), 0));
    let _ = wm.pointer(at(10, 8, L));
    assert_eq!((frame(&wm, a).x(), frame(&wm, a).y()), (8, 7));
    // While paused, and with no window, nobody is told.
    let _ = wm.interrupt(Interruption::Pause);
    assert_eq!(wm.interrupt(Interruption::KeyGap), Outcome::default());
    let mut empty = Wm::new(W, H, M);
    assert_eq!(empty.interrupt(Interruption::KeyGap), Outcome::default());
}

#[test]
fn a_pause_or_a_gap_ends_a_grab_and_counts_it() {
    for why in [Interruption::Pause, Interruption::Gap] {
        let mut wm = wm();
        let a = open(&mut wm, 10, 10, 10, 8);
        let c = wm.client(a).expect("open");
        let _ = wm.pointer(at(c.x(), c.y(), L));
        let _ = wm.interrupt(why);
        assert_eq!((wm.grabbing(), wm.counts().grab_ends), (None, 1), "{why:?}");
    }
}

#[test]
fn a_press_in_an_event_after_an_overrun_isnt_a_press() {
    let mut wm = wm();
    let a = open(&mut wm, 10, 10, 10, 8);
    let c = wm.client(a).expect("open");
    // Nothing held before; the event after the overrun holds the left
    // button, pressed in the frames lost.
    let out = wm.pointer(Pointer { after_overrun: true, ..at(c.x(), c.y(), L) });
    assert_eq!(out.deliveries, [Delivery::Lost(a)]);
    assert_eq!((wm.grabbing(), wm.counts().ignored_presses), (None, 1));
    assert_eq!(wm.pointer(at(c.x(), c.y(), NONE)).deliveries, [Delivery::PointerEnter { window: a, x: 0, y: 0 }]);
    assert!(matches!(wm.pointer(at(c.x(), c.y(), L)).deliveries[..], [Delivery::PointerDown { .. }]));
}

#[test]
fn presses_are_counted_as_ignored_only_after_an_interruption() {
    let mut wm = wm();
    let _a = open(&mut wm, 10, 10, 10, 8);
    let _ = wm.interrupt(Interruption::Pause);
    let _ = wm.resume(L);
    // Each press while the baseline's buttons are down counts once.
    let _ = wm.pointer(at(1, 1, L.with(R)));
    let _ = wm.pointer(at(1, 1, L));
    let _ = wm.pointer(at(1, 1, L.with(R)));
    assert_eq!(wm.counts().ignored_presses, 2);
    let _ = wm.pointer(at(1, 1, NONE));
    // A press on the desktop and another button with it: ignored, not
    // counted.
    let _ = wm.pointer(at(1, 1, L));
    let _ = wm.pointer(at(1, 1, L.with(R)));
    let _ = wm.pointer(at(1, 1, NONE));
    assert_eq!(wm.counts().ignored_presses, 2);
}

#[test]
fn a_focus_loss_while_paused_is_held_back() {
    let mut wm = wm();
    let _a = open(&mut wm, 0, 0, 5, 5);
    let b = open(&mut wm, 10, 0, 5, 5);
    assert_eq!(wm.interrupt(Interruption::Pause).deliveries, [Delivery::FocusLost(b)]);
    // Opening C moves the focus from B to C: neither is told now.
    let (c, out) = wm.open("c", 5, 5, 20, 0, crate::Focus::Take);
    assert_eq!(out.deliveries, []);
    assert_eq!(wm.resume(NONE).deliveries, [Delivery::FocusGained(c)]);
}

/// What the picture shows at a pixel: the painter's algorithm, back to
/// front, the last window covering it wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Px {
    Desktop,
    Window { id: WindowId, part: Part, focused: bool },
}

fn painted(wm: &Wm, x: i32, y: i32) -> Px {
    let mut px = Px::Desktop;
    for w in wm.windows().iter().filter(|w| !w.is_minimized()) {
        // A panel is frameless: all client.
        let part = if w.is_panel() {
            w.frame().contains(x, y).then_some(Part::Client)
        } else {
            wm.metrics().part_at(&w.frame(), x, y)
        };
        if let Some(part) = part {
            px = Px::Window { id: w.id(), part, focused: wm.focused() == Some(w.id()) };
        }
    }
    px
}

/// The front window that takes the focus: neither a panel nor minimized.
fn front(wm: &Wm) -> Option<WindowId> {
    wm.windows().iter().rev().find(|w| !w.is_panel() && !w.is_minimized()).map(|w| w.id())
}

fn full(wm: &Wm) -> Vec<Px> {
    (0..H as i32).flat_map(|y| (0..W as i32).map(move |x| (x, y))).map(|(x, y)| painted(wm, x, y)).collect()
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn range(&mut self, lo: i32, hi: i32) -> i32 {
        lo + (self.next() % (hi - lo) as u64) as i32
    }
    fn pick<T: Copy>(&mut self, of: &[T]) -> Option<T> {
        (!of.is_empty()).then(|| of[self.next() as usize % of.len()])
    }
    fn one_in(&mut self, n: u64) -> bool {
        self.next().is_multiple_of(n)
    }
    /// A random pixel of `r` (its corner if it is empty).
    fn point_in(&mut self, r: Rect) -> (i32, i32) {
        (r.x() + self.range(0, r.w().max(1) as i32), r.y() + self.range(0, r.h().max(1) as i32))
    }
}

/// An owner answering a close-box click: it closes its window now and
/// then. Returns how many clicks there were.
fn answer_closes(wm: &mut Wm, rng: &mut Rng, out: &Outcome, outs: &mut Vec<Outcome>) -> u32 {
    let mut clicks = 0;
    for d in &out.deliveries {
        if let Delivery::Close(id) = *d {
            clicks += 1;
            if rng.one_in(2) {
                outs.extend(wm.close(id));
            }
        }
    }
    clicks
}

#[test]
fn resize_damages_shrunk_area_clamps_edges_and_rejects_panels() {
    let mut wm = wm();
    let (panel, _) = wm.open_panel("panel", 4);
    let id = open(&mut wm, 4, 2, 16, 12);
    let old = frame(&wm, id);

    // Grow: client size updates and both old and new frames are damaged.
    let out = wm.resize(id, 20, 14).expect("grow");
    let grown = frame(&wm, id);
    assert_eq!(wm.client(id).map(|c| (c.w(), c.h())), Some((20, 14)));
    assert!(covers(&out, old) && covers(&out, grown));

    // Shrink: damage covers every pixel of `old - new` (kills dropping `damage.add(old)`).
    let out = wm.resize(id, 8, 6).expect("shrink");
    let shrunk = frame(&wm, id);
    assert_eq!(wm.client(id).map(|c| (c.w(), c.h())), Some((8, 6)));
    assert!(covers(&out, grown), "shrink damage must cover old frame minus new frame");
    assert!(covers(&out, shrunk));

    // Same size produces no damage.
    let same = wm.resize(id, 8, 6).expect("same size");
    assert!(same.damage.is_empty());

    // Edge clamp: a window placed near the left edge with a wide frame is
    // clamped back into the reachable strip when shrunk (kills skipping `clamp`).
    let edge = open(&mut wm, -19, 2, 20, 6);
    assert_eq!(frame(&wm, edge).x(), clamped(frame(&wm, edge).w(), wm.work_height(), -19, 2).0);
    let out = wm.resize(edge, 6, 6).expect("edge shrink");
    let after = frame(&wm, edge);
    assert_eq!((after.x(), after.y()), clamped(after.w(), wm.work_height(), -19, 2));
    assert!(covers(&out, after));

    // Panels cannot be resized.
    assert!(wm.resize(panel, 10, 10).is_none());
}

#[test]
fn repainting_only_the_damage_matches_repainting_everything() {
    let buttons = [L, R, Buttons::MIDDLE];
    let (mut clicks, mut drags, mut follows, mut downs) = (0, 0, 0, 0);
    let (mut grab_seconds, mut held_resumes) = (0, 0);
    let (mut minimized, mut restored, mut panel_presses, mut resized) = (0, 0, 0, 0);
    for (n, seed) in [1, 0xdead_beef, 0x1234_5678_9abc_def1, 42, 7, 0x5eed].into_iter().enumerate() {
        let mut rng = Rng(seed);
        let mut wm = wm();
        // Half the seeds with a panel along the bottom (#157's taskbar).
        let panel = (n % 2 == 1).then(|| wm.open_panel("panel", 4).0);
        let work = wm.work_height();
        let mut o = Owners::default();
        let mut screen = full(&wm);
        // What the tablet holds (it goes on while the desktop is paused).
        let mut held = NONE;
        let mut ids: Vec<WindowId> = Vec::new();
        // A drag's offset from the frame's corner, as it started.
        let mut drag: Option<(WindowId, i32, i32)> = None;
        let mut pointer_seen = false;
        let mut last = (0, 0);
        for step in 0..4000 {
            // The windows (not the panel), on the screen or minimized.
            let ids_now: Vec<WindowId> = wm.windows().iter().filter(|w| !w.is_panel()).map(|w| w.id()).collect();
            let shown: Vec<WindowId> =
                wm.windows().iter().filter(|w| !w.is_panel() && !w.is_minimized()).map(|w| w.id()).collect();
            let mut outs = Vec::new();
            match rng.range(0, 19) {
                0 | 1 if ids_now.len() < 6 => {
                    let (x, y) = (rng.range(-10, W as i32 + 5), rng.range(-10, H as i32 + 5));
                    let (id, out) =
                        wm.open("w", rng.range(0, 20) as u32, rng.range(0, 14) as u32, x, y, crate::Focus::Take);
                    ids.push(id);
                    outs.push(out);
                }
                // Sometimes an id already closed.
                2 => outs.extend(rng.pick(&ids).and_then(|id| wm.close(id))),
                // Minimize or restore one (sometimes in the wrong state:
                // nothing).
                16 => {
                    let got = rng.pick(&ids_now).and_then(|id| wm.minimize(id));
                    minimized += u32::from(got.is_some());
                    outs.extend(got);
                }
                17 => {
                    let got = rng.pick(&ids_now).and_then(|id| wm.restore(id));
                    restored += u32::from(got.is_some());
                    outs.extend(got);
                }
                18 => {
                    let got = rng
                        .pick(&ids_now)
                        .and_then(|id| wm.resize(id, rng.range(1, 24) as u32, rng.range(1, 16) as u32));
                    resized += u32::from(got.is_some());
                    outs.extend(got);
                }
                3 => outs.extend(rng.pick(&ids_now).and_then(|id| wm.focus(id))),
                4 => outs.extend(
                    rng.pick(&ids_now)
                        .and_then(|id| wm.move_to(id, rng.range(-50, W as i32 + 50), rng.range(-50, H as i32 + 50))),
                ),
                5 => {
                    let why = match rng.range(0, 3) {
                        0 => Interruption::Pause,
                        1 => Interruption::Gap,
                        _ => Interruption::KeyGap,
                    };
                    if why == Interruption::Gap && !wm.is_paused() {
                        pointer_seen = false;
                    }
                    outs.push(wm.interrupt(why));
                }
                6 => {
                    if wm.is_paused() && !held.is_empty() {
                        held_resumes += 1;
                    }
                    outs.push(wm.resume(held));
                }
                // A click (press and release at one place, as the
                // harness's `click` sends it) on a window's close box,
                // title bar or client.
                7 if held.is_empty() && !shown.is_empty() => {
                    let id = rng.pick(&shown).expect("a window");
                    let f = frame(&wm, id);
                    let kind = rng.range(0, 4);
                    let aim = match kind {
                        0 => wm.metrics().close_box(&f),
                        1 => wm.metrics().title_bar(&f),
                        2 => wm.metrics().minimize_box(&f),
                        _ => wm.metrics().client(&f),
                    };
                    let (x, y) = rng.point_in(aim);
                    for b in [L, NONE] {
                        let was_paused = wm.is_paused();
                        let out = wm.pointer(at(x, y, b));
                        if !was_paused {
                            pointer_seen = true;
                            last = (x, y);
                        }
                        let n = answer_closes(&mut wm, &mut rng, &out, &mut outs);
                        if kind == 0 {
                            clicks += n;
                        }
                        outs.push(out);
                    }
                }
                _ => {
                    if rng.one_in(3) {
                        let b = rng.pick(&buttons).expect("buttons");
                        held = if held.contains(b) { held.without(b) } else { held.with(b) };
                    }
                    // Aim at a window's parts often, so drags, grabs and
                    // close-box clicks happen.
                    let (x, y) = match rng.pick(&shown).filter(|_| rng.one_in(2)) {
                        Some(id) => {
                            let f = frame(&wm, id);
                            let aim = match rng.range(0, 4) {
                                0 => wm.metrics().title_bar(&f),
                                1 => wm.metrics().close_box(&f),
                                2 => wm.metrics().minimize_box(&f),
                                _ => f,
                            };
                            rng.point_in(aim)
                        }
                        None => match panel.filter(|_| rng.one_in(4)) {
                            Some(p) => rng.point_in(frame(&wm, p)),
                            None => (rng.range(-8, W as i32 + 8), rng.range(-8, H as i32 + 8)),
                        },
                    };
                    if wm.grabbing().is_some() && !held.without(wm.buttons()).is_empty() {
                        grab_seconds += 1;
                    }
                    let p = Pointer { after_overrun: rng.one_in(40), ..at(x, y, held) };
                    // A first press on a client is that window's (unless the
                    // event follows an overrun: then it went down in the
                    // frames lost, not a press).
                    let first = (wm.is_idle() && !wm.is_paused() && wm.buttons().is_empty() && !p.after_overrun)
                        .then(|| held.each().next())
                        .flatten()
                        .and_then(|b| match wm.hit(x, y) {
                            Hit::Window(id, Part::Client) => Some((id, b)),
                            _ => None,
                        });
                    let was_paused = wm.is_paused();
                    let out = wm.pointer(p);
                    if !was_paused {
                        pointer_seen = true;
                        last = (x, y);
                    }
                    if first.is_some_and(|(id, _)| Some(id) == panel) {
                        panel_presses += 1;
                    }
                    if let Some((id, b)) = first {
                        assert!(
                            out.deliveries.iter().any(|d| matches!(*d, Delivery::PointerDown { window, button, .. } if window == id && button == b)),
                            "seed {seed:#x} step {step}: a first press on {id:?}'s client: {:?}",
                            out.deliveries
                        );
                        downs += 1;
                    }
                    // A drag follows the pointer, clamped.
                    match (wm.dragging(), drag) {
                        (Some(id), Some((was, dx, dy))) if id == was => {
                            let f = frame(&wm, id);
                            assert_eq!(
                                (f.x(), f.y()),
                                clamped(f.w(), work, x - dx, y - dy),
                                "seed {seed:#x} step {step}"
                            );
                            follows += 1;
                        }
                        (Some(id), _) => {
                            let f = frame(&wm, id);
                            drag = Some((id, x - f.x(), y - f.y()));
                            drags += 1;
                        }
                        (None, _) => drag = None,
                    }
                    answer_closes(&mut wm, &mut rng, &out, &mut outs);
                    outs.insert(0, out);
                }
            }
            if wm.dragging().is_none() {
                drag = None;
            }
            for out in &outs {
                // Repaint only the damage, on the screen.
                for d in out.damage.rects() {
                    if let Some(r) = d.clip(W, H) {
                        for y in r.y()..r.bottom() {
                            for x in r.x()..r.right() {
                                screen[(y as u32 * W + x as u32) as usize] = painted(&wm, x, y);
                            }
                        }
                    }
                }
                o.deliver(out);
            }
            assert_eq!(screen, full(&wm), "seed {seed:#x} step {step}: damage missed a change");
            // A drag lasts only while the left button is held.
            if wm.dragging().is_some() {
                assert!(wm.buttons().contains(L), "seed {seed:#x} step {step}: a drag without the left button");
            }
            // Exactly one window is focused (the front one that is neither
            // a panel nor minimized), or none; a grab is always the focused
            // window's, or a panel's (a press on it doesn't focus).
            assert_eq!(wm.focused(), front(&wm), "seed {seed:#x} step {step}");
            if let Some(g) = wm.grabbing() {
                assert!(wm.focused() == Some(g) || Some(g) == panel, "seed {seed:#x} step {step}");
            }
            // The panel stays in front of every window.
            if let Some(p) = panel {
                assert_eq!(wm.windows().last().map(|w| w.id()), Some(p), "seed {seed:#x} step {step}");
            }
            // Hit testing agrees with the picture.
            for _ in 0..4 {
                let (x, y) = (rng.range(0, W as i32), rng.range(0, H as i32));
                let want = match painted(&wm, x, y) {
                    Px::Desktop => Hit::Desktop,
                    Px::Window { id, part, .. } => Hit::Window(id, part),
                };
                assert_eq!(wm.hit(x, y), want, "seed {seed:#x} step {step} ({x}, {y})");
            }
            // Hover invariant: unpaused, with no gesture and pointer_seen, hovered() == client_at(last).
            if wm.is_paused() {
                assert_eq!(wm.hovered(), None, "seed {seed:#x} step {step}: hovered while paused");
            } else if wm.is_idle() && pointer_seen {
                let want_hover = match wm.hit(last.0, last.1) {
                    Hit::Window(id, Part::Client) => Some(id),
                    _ => None,
                };
                assert_eq!(wm.hovered(), want_hover, "seed {seed:#x} step {step}: hover out of sync at {last:?}");
            }
            // The owners agree with the window manager: only the grabbing
            // window thinks buttons are held, and only buttons held; and
            // no release ever came for something never pressed.
            o.read();
            for (w, b) in o.holding() {
                assert_eq!(wm.grabbing(), Some(w), "seed {seed:#x} step {step}: {w:?} holds {b:?}");
                assert!(
                    wm.buttons().contains(b),
                    "seed {seed:#x} step {step}: {w:?} holds {b:?} of {:?}",
                    wm.buttons()
                );
            }
            assert_eq!(o.strays(), (0, 0), "seed {seed:#x} step {step}: a stray release reached a queue");
            o.keep(&wm);
        }
    }
    // The model reached what it checks.
    assert!(
        clicks >= 10
            && drags >= 10
            && follows >= 20
            && downs >= 20
            && grab_seconds >= 10
            && held_resumes >= 5
            && minimized >= 10
            && restored >= 10
            && panel_presses >= 10
            && resized >= 10,
        "close-box clicks {clicks}, drags {drags} (followed {follows} times), first presses {downs}, \
         second buttons in a grab {grab_seconds}, resumes with buttons held {held_resumes}, \
         minimized {minimized}, restored {restored}, presses on the panel {panel_presses}, resized {resized}"
    );
}

#[test]
fn opening_with_keep_preserves_focus_and_stacks_behind_it() {
    let mut wm = wm();
    let (first, _) = wm.open("first", 8, 8, 0, 0, crate::Focus::Take);
    let (panel, _) = wm.open_panel("panel", 2);
    let (behind, out) = wm.open("behind", 8, 8, 2, 2, crate::Focus::Keep);
    assert_eq!(wm.focused(), Some(first));
    assert!(out.deliveries.is_empty());
    assert_eq!(wm.windows().iter().map(|w| w.id()).collect::<Vec<_>>(), [behind, first, panel]);
    assert!(covers(&out, frame(&wm, behind)));
    let _ = wm.close(first);
    assert_eq!(wm.focused(), Some(behind));
    let (old, out) = wm.set_title(behind, alloc::sync::Arc::from("changed")).unwrap();
    assert_eq!(&*old, "behind");
    assert_eq!(wm.window(behind).unwrap().title(), "changed");
    assert!(covers(&out, frame(&wm, behind)));
    let mut empty = Wm::new(W, H, M);
    let (quiet, out) = empty.open("quiet", 4, 4, 0, 0, crate::Focus::Keep);
    assert_eq!(empty.focused(), None);
    assert!(out.deliveries.is_empty());
    let (panel, _) = empty.open_panel("panel", 2);
    let (front, _) = empty.open("front", 4, 4, 0, 0, crate::Focus::Keep);
    assert_eq!(empty.focused(), None);
    assert_eq!(empty.windows().iter().map(|w| w.id()).collect::<Vec<_>>(), [quiet, front, panel]);
}

#[test]
fn ungrabbed_hover_tracks_enter_move_leave_and_stacking() {
    let mut wm = wm();
    let a = open(&mut wm, 0, 0, 12, 10);
    let b = open(&mut wm, 6, 6, 12, 10);
    let ca = wm.client(a).unwrap();
    let cb = wm.client(b).unwrap();
    assert_eq!(wm.hovered(), None);

    // Move onto desktop: no hover.
    assert_eq!(wm.pointer(at(35, 25, NONE)), Outcome::default());
    assert_eq!(wm.hovered(), None);

    // Move onto B's title bar: not client area, still no hover.
    let tb = M.title_bar(&frame(&wm, b));
    assert_eq!(wm.pointer(at(tb.x() + 1, tb.y() + 1, NONE)), Outcome::default());
    assert_eq!(wm.hovered(), None);

    // Enter B's client area, then move inside it.
    let out = wm.pointer(at(cb.x() + 1, cb.y() + 2, NONE));
    assert_eq!(out.deliveries, [Delivery::PointerEnter { window: b, x: 1, y: 2 }]);
    assert_eq!(wm.hovered(), Some(b));
    let out = wm.pointer(at(cb.x() + 3, cb.y() + 2, NONE));
    assert_eq!(out.deliveries, [Delivery::PointerMove { window: b, x: 3, y: 2, buttons: NONE }]);

    // Move directly into A's exposed client area: Leave(B), then Enter(A).
    let out = wm.pointer(at(ca.x() + 1, ca.y() + 1, NONE));
    assert_eq!(out.deliveries, [Delivery::PointerLeave(b), Delivery::PointerEnter { window: a, x: 1, y: 1 }]);
    assert_eq!(wm.hovered(), Some(a));

    // Move into overlap where B is in front: Leave(A), Enter(B).
    let ox = cb.x();
    let oy = cb.y();
    assert_eq!(wm.hit(ox, oy), Hit::Window(b, Part::Client));
    let out = wm.pointer(at(ox, oy, NONE));
    assert_eq!(out.deliveries, [Delivery::PointerLeave(a), Delivery::PointerEnter { window: b, x: 0, y: 0 }]);

    // Raising A over the pointer leaves B and enters A.
    let out = wm.focus(a).unwrap();
    assert_eq!(
        out.deliveries,
        [
            Delivery::FocusLost(b),
            Delivery::FocusGained(a),
            Delivery::PointerLeave(b),
            Delivery::PointerEnter { window: a, x: ox - ca.x(), y: oy - ca.y() },
        ]
    );
    assert_eq!(wm.hovered(), Some(a));

    // Minimizing A leaves A and enters B underneath.
    let out = wm.minimize(a).unwrap();
    assert_eq!(
        out.deliveries,
        [
            Delivery::PointerLeave(a),
            Delivery::FocusLost(a),
            Delivery::FocusGained(b),
            Delivery::PointerEnter { window: b, x: 0, y: 0 },
        ]
    );
    assert_eq!(wm.hovered(), Some(b));

    // Closing B while hovered enters nothing (A is minimized).
    let out = wm.close(b).unwrap();
    assert!(out.deliveries.is_empty());
    assert_eq!(wm.hovered(), None);
}

#[test]
fn hover_syncs_on_layout_changes_under_a_still_pointer() {
    // Opening a window covering (0, 0) before any pointer event emits no Enter (kills dropping `!pointer_seen`).
    let mut initial = wm();
    let (panel0, out0) = initial.open_panel("panel", H);
    assert!(out0.deliveries.is_empty());
    assert_eq!(initial.hovered(), None);
    let _ = initial.close(panel0);

    // Move pointer to (12, 12) on empty desktop, then open window A under it -> Enter(A).
    let mut wm = wm();
    assert_eq!(wm.pointer(at(12, 12, NONE)), Outcome::default());
    let (a, out) = wm.open("a", 12, 10, 6, 4, crate::Focus::Take);
    let ca = wm.client(a).unwrap();
    assert!(ca.contains(12, 12));
    assert_eq!(
        out.deliveries,
        [Delivery::FocusGained(a), Delivery::PointerEnter { window: a, x: 12 - ca.x(), y: 12 - ca.y() }]
    );
    assert_eq!(wm.hovered(), Some(a));

    // Open window B covering the still pointer -> Leave(A), Enter(B).
    let (b, out) = wm.open("b", 12, 10, 6, 4, crate::Focus::Take);
    let cb = wm.client(b).unwrap();
    assert_eq!(
        out.deliveries,
        [
            Delivery::FocusLost(a),
            Delivery::FocusGained(b),
            Delivery::PointerLeave(a),
            Delivery::PointerEnter { window: b, x: 12 - cb.x(), y: 12 - cb.y() },
        ]
    );
    assert_eq!(wm.hovered(), Some(b));

    // Close front window B with A beneath it under the still pointer -> Enter(A).
    let out = wm.close(b).unwrap();
    assert_eq!(
        out.deliveries,
        [Delivery::FocusGained(a), Delivery::PointerEnter { window: a, x: 12 - ca.x(), y: 12 - ca.y() }]
    );
    assert_eq!(wm.hovered(), Some(a));

    // move_to moves A away from the still pointer -> Leave(A); moving it back -> Enter(A).
    let out = wm.move_to(a, 24, 4).unwrap();
    assert_eq!(out.deliveries, [Delivery::PointerLeave(a)]);
    assert_eq!(wm.hovered(), None);
    let out = wm.move_to(a, 6, 4).unwrap();
    let ca = wm.client(a).unwrap();
    assert_eq!(out.deliveries, [Delivery::PointerEnter { window: a, x: 12 - ca.x(), y: 12 - ca.y() }]);
    assert_eq!(wm.hovered(), Some(a));

    // resize shrinks A off the still pointer -> Leave(A); growing it back -> Enter(A).
    let out = wm.resize(a, 3, 3).unwrap();
    assert_eq!(out.deliveries, [Delivery::PointerLeave(a)]);
    assert_eq!(wm.hovered(), None);
    let out = wm.resize(a, 12, 10).unwrap();
    let ca = wm.client(a).unwrap();
    assert_eq!(out.deliveries, [Delivery::PointerEnter { window: a, x: 12 - ca.x(), y: 12 - ca.y() }]);
    assert_eq!(wm.hovered(), Some(a));

    // Pause leaves A; resume under the still pointer re-enters A.
    let out = wm.interrupt(Interruption::Pause);
    assert_eq!(out.deliveries, [Delivery::FocusLost(a), Delivery::PointerLeave(a)]);
    assert_eq!(wm.hovered(), None);
    let out = wm.resume(NONE);
    assert_eq!(
        out.deliveries,
        [Delivery::FocusGained(a), Delivery::PointerEnter { window: a, x: 12 - ca.x(), y: 12 - ca.y() }]
    );
    assert_eq!(wm.hovered(), Some(a));

    // open_panel covering the still pointer leaves A and enters the panel.
    let (panel, out) = wm.open_panel("bar", H - 10);
    let cp = wm.client(panel).unwrap();
    assert!(cp.contains(12, 12));
    assert!(out.deliveries.contains(&Delivery::PointerLeave(a)));
    assert!(out.deliveries.contains(&Delivery::PointerEnter { window: panel, x: 12 - cp.x(), y: 12 - cp.y() }));
    assert_eq!(wm.hovered(), Some(panel));
}

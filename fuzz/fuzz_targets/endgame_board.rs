//! The swarm-level endgame ledger under adversarial bookkeeping: random
//! out-of-range or duplicate operations answer with values or typed
//! errors, the per-block chase cap holds, and the queries stay total —
//! the `endgame_bookkeeping_never_panics` property with the corpus
//! steering the operation mix.

#![no_main]

use libfuzzer_sys::fuzz_target;

use magnetite_fuzz::draw;

fuzz_target!(|input: &[u8]| {
    use magnetite_core::downloader::{BLOCK_LEN, BlockPlan};
    use magnetite_core::endgame::{EndgameBoard, MAX_REQUESTS_PER_BLOCK};

    let Some((piece_count, piece_length, last_length, operations)) = draw(
        (
            1_u32..=6_u32,
            1_u32..=40_000_u32,
            1_u32..=40_000_u32,
            proptest::collection::vec(
                (proptest::num::u32::ANY, proptest::num::u32::ANY, proptest::num::u8::ANY),
                0..64,
            ),
        ),
        input,
    ) else {
        return;
    };
    let last_length = last_length.min(piece_length);
    let total = u64::from(piece_count - 1) * u64::from(piece_length) + u64::from(last_length);
    let Ok(mut board) = EndgameBoard::new(piece_count, piece_length, total) else {
        return;
    };
    let block_bound: u32 = (0..piece_count)
        .map(|index| {
            let length = if index + 1 == piece_count {
                last_length
            } else {
                piece_length
            };
            length.div_ceil(BLOCK_LEN)
        })
        .sum();

    for (index, begin, op) in operations {
        let plan = BlockPlan {
            index,
            begin,
            length: BLOCK_LEN,
        };
        match op % 6 {
            0 | 1 => {
                let _ = board.record_request(&plan);
            }
            2 => {
                let _ = board.release_request(index, begin);
            }
            3 => {
                let _ = board.mark_block(index, begin);
            }
            4 => {
                let _ = board.mark_piece(index);
            }
            _ => {
                let _ = board.reset_piece(index);
            }
        }
        // Total queries, and the cap holds no matter what happened.
        assert!(
            board.requests_for(index, begin) <= MAX_REQUESTS_PER_BLOCK,
            "the chase cap holds under hostile bookkeeping"
        );
        let _ = board.is_missing(index, begin);
        let _ = board.is_done(index);
        assert!(
            board.missing_blocks() <= block_bound,
            "the ledger never counts more blocks than the layout has"
        );
        let _ = board.in_endgame();
        let _ = board.pick_endgame();
    }
});

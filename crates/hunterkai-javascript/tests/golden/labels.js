// Labelled break and continue across nested loops, and a labelled block.
function find(grid, wanted) {
  let hit = null;
  outer: for (const row of grid) {
    for (const cell of row) {
      if (cell === wanted) {
        hit = cell;
        break outer;
      }
      if (!cell) continue outer;
    }
  }
  check: {
    if (!hit) break check;
    hit = hit.value;
  }
  return hit;
}

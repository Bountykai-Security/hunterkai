// while and do-while loops; a loop that exits only through break.
function drain(queue) {
  let item = queue.first;
  let seen = 0;
  while (item) {
    seen = seen + 1;
    item = item.next;
  }
  do {
    seen--;
  } while (seen > 0);
  while (true) {
    const job = queue.pop();
    if (job.done) break;
    run(job);
  }
  return seen;
}

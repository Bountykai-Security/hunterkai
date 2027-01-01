// Promise chains and nested callbacks; repeated callback names get #n suffixes.
function fetchAll(ids) {
  return Promise.all(ids.map((id) => api.get(id)))
    .then((rows) => rows.filter((r) => r.ok))
    .then((rows) => rows.map((r) => r.value))
    .catch((err) => { throw err; });
}

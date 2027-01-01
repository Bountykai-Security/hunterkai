// export default with a named class: the export names the class binding.
export default class Controller {
  index(req) { return req.query; }
}

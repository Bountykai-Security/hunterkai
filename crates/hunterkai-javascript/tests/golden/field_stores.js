class Report extends Base {
  size = 0;

  constructor(name, parts) {
    super(name);
    this.name = this.title = name;
    if (parts) {
      this.name = parts[0];
    } else if (!name) {
      throw new Error(this.title);
    }
    this.name = clean(this.name);
    for (const part of parts) {
      this.name = part;
    }
  }
}

class Watched {
  constructor(name) {
    this.name = name;
    register(this);
    this.name = clean(name);
  }
}

class Bound {
  onEnd = () => this.name;

  constructor(name, stream) {
    this.name = name;
    stream.on("end", this.onEnd);
    this.name = clean(name);
  }
}

class OnOneBranch {
  constructor(name) {
    this.name = name;
    if (name.length > 9) this.name = clean(name);
  }
}

class Lazy {
  constructor(name) {
    this.name = name;
    this.read = () => this.name;
    this.name = clean(this.read());
  }
}

class Conditional {
  constructor(name) {
    this.name = name;
    name && (this.name = clean(name));
    this.name ||= name;
  }
}

function options(name) {
  const opts = {};
  opts.name = name;
  opts["name"] = clean(opts.name);
  run(opts);
}

function hoisted(name) {
  const opts = {};
  opts.name = name;
  opts.name = clean(read());
  function read() {
    return opts.name;
  }
}

function built(names) {
  for (const name of names) {
    const report = new Report(name, []);
    report.name = name;
    report.name += ".txt";
    report.name = clean(report.name);
    report.save();
  }
}

async function awaited(name) {
  const report = new Report(name, []);
  report.name = name;
  await tick();
  report.name = "x";
}

class Shared {
  constructor(name) {
    this.name = name;
    this.name = clean(name);
    return registry.get(this.name);
  }
}

function keyed(name, out) {
  const opts = {};
  opts.name = name;
  out[opts.name] = opts.name = clean(name);
}

class Counted {
  constructor(name, key) {
    this.count++;
    log((this.size = 1));
    this.name = name;
    this.name = clean(name);
  }
}

class Keyed {
  constructor(name, key) {
    this[key] = 1;
    this.name = name;
    this.name = clean(name);
  }
}

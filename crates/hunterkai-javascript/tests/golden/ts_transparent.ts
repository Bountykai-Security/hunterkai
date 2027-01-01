// as, satisfies, non-null and angle-bracket assertions do not change the value.
function f(input: unknown, cfg: any) {
  const a = input as string;
  const b = (cfg.value as unknown) as number;
  const c = cfg!.name!;
  const d = <string>cfg.other;
  const e = { k: 1 } satisfies Record<string, number>;
  const g = parse<Options>(input);
  const h = factory<T>;
  return [a, b, c, d, e, g, h];
}

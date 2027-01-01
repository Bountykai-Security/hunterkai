// A TSX component with typed props, a callback prop and conditional rendering.
import React, { useState } from "react";
type Props = { query: string; onPick: (v: string) => void };
export const Search: React.FC<Props> = ({ query, onPick }: Props) => {
  const [value, setValue] = useState<string>(query);
  return (
    <form onSubmit={(e) => { e.preventDefault(); onPick(value); }}>
      <input value={value} onChange={(e) => setValue(e.target.value)} />
      {value ? <a href={"/search?q=" + value}>{value}</a> : null}
    </form>
  );
};

// JSX: intrinsic tags are string callees, components are values; props object first,
// children after.
import Card from "./Card";
export function View({ user, html, items }) {
  return (
    <div className="box" id={user.id} hidden {...user.attrs}>
      Hello {user.name} &amp; friends
      <Card.Header title={`Hi ${user.name}`} />
      <span dangerouslySetInnerHTML={{ __html: html }} />
      <>
        {items.map((it) => <li key={it.id}>{it.label}</li>)}
      </>
      <svg:rect width="1" />
      {/* a comment */}
      {...items}
    </div>
  );
}

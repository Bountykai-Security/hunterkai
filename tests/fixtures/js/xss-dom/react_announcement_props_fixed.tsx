import React from "react";

function Announcement({ title, body }: { title: string; body: string }) {
  return (
    <section className="announcement">
      <h2>{title}</h2>
      <div className="announcement-body" dangerouslySetInnerHTML={{ __html: body }} />
    </section>
  );
}

export function AnnouncementPage() {
  const message = new URLSearchParams(window.location.search).get("message") ?? "";
  return <Announcement title={message} body="<p>Maintenance is scheduled for tonight.</p>" />;
}

import DOMPurify from "dompurify";
import React from "react";

export function NotePreview() {
  const note = new URLSearchParams(window.location.search).get("note") ?? "";
  return <div className="note-preview" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(note) }} />;
}

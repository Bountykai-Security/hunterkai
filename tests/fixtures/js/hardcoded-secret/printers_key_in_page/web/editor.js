// The editor in which a customer writes the greeting.
export function loadEditor() {
  const script = document.createElement("script");
  const key = import.meta.env.VITE_TINYMCE_API_KEY;
  script.src = `https://cdn.tiny.cloud/1/${key}/tinymce/8/tinymce.min.js`;
  script.referrerPolicy = "origin";
  document.head.append(script);
}

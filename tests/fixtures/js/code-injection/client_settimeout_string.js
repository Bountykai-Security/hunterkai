function showPanel(name) {
  document.querySelectorAll(".panel").forEach((panel) => {
    panel.hidden = panel.id !== name;
  });
}

const requested = decodeURIComponent(window.location.hash.slice(1));
setTimeout("showPanel('" + requested + "')", 0);

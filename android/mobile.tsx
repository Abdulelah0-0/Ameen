import { createRoot } from "react-dom/client";
import Home from "../app/page";
import "../app/globals.css";
import { attachExportPort } from "../app/save-file";

window.addEventListener("message", (event) => {
  if (event.data === "ameen:save" && event.ports.length === 1) {
    attachExportPort(event.ports[0]);
    document.documentElement.dataset.exportReady = "true";
  }
}, { once: false });

createRoot(document.getElementById("root")!).render(<Home />);

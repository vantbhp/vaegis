import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/app.css";
import { App } from "./App";
import { LocaleProvider } from "./i18n";

const rootEl = document.getElementById("root");
if (!rootEl) {
  throw new Error("VAegis desktop mount point #root not found.");
}

createRoot(rootEl).render(
  <StrictMode>
    <LocaleProvider>
      <App />
    </LocaleProvider>
  </StrictMode>
);

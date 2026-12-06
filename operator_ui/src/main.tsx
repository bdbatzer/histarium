import { render } from "preact";
import "./styles/app.css";
import { App } from "./App";
import { Controller } from "./state/controller";
import { installAdoptedStyleShim } from "./terminal/csp_styles";
import { ControllerContext } from "./ui/context";

installAdoptedStyleShim();
const controller = new Controller();
const root = document.getElementById("app");
if (root) {
  render(
    <ControllerContext.Provider value={controller}>
      <App />
    </ControllerContext.Provider>,
    root,
  );
  void controller.boot();
}

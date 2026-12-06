// xterm.js 6 injects `<style>` elements (scrollbar colours, the DOM renderer's theme and cell-size rules).
// The operator CSP is `style-src 'self'` with no 'unsafe-inline', which blocks any `<style>` element whose
// text is set from script, so without this shim the terminal would lose its ANSI colours and scrollbar.
//
// Constructable stylesheets (`new CSSStyleSheet()` + `adoptedStyleSheets`) are not subject to that check:
// the CSS is parsed through the CSSOM, not from markup. This shim hands xterm a hidden stand-in element for each `<style>` whose
// `textContent` setter routes the CSS into a constructable sheet adopted by the document instead. It
// changes nothing for any other element, and the CSP stays strict (no 'unsafe-inline', no nonce).
//
// The CSS text comes from xterm.js itself (colours from OUR theme object), not from terminal output.

let installed = false;

export function installAdoptedStyleShim(doc: Document = document): void {
  if (installed) return;
  if (typeof CSSStyleSheet === "undefined" || !("adoptedStyleSheets" in doc) || !("replaceSync" in CSSStyleSheet.prototype)) {
    return; // old browser: xterm.js falls back to blocked styles (uncoloured but usable)
  }
  installed = true;
  const original = doc.createElement.bind(doc);
  doc.createElement = ((tag: string, options?: ElementCreationOptions) => {
    const name = tag.toLowerCase();
    if (name === "span") return cssomStyled(original("span", options));
    if (name !== "style") return original(tag, options);
    // Not a real <style> (even an empty one is a CSP violation): a hidden stand-in that carries the text.
    const stand = original("div");
    stand.hidden = true;
    adoptSheet(doc, stand);
    return stand;
  }) as Document["createElement"];
}

/**
 * xterm's DOM renderer also writes `style` attributes on its cell spans (true-colour cells, and every selected cell,
 * which the touch Select and Option-drag produce), and the CSP blocks a `style` attribute set from script. Through
 * the CSSOM (`style.cssText`) the same declarations are allowed. The values are xterm's own: colours it formats as
 * hex from cell attributes, never text from the terminal.
 */
function cssomStyled(element: HTMLElement): HTMLElement {
  const setAttribute = element.setAttribute.bind(element);
  element.setAttribute = (name: string, value: string) => {
    if (name.toLowerCase() === "style") element.style.cssText = value;
    else setAttribute(name, value);
  };
  return element;
}

function adoptSheet(doc: Document, element: HTMLElement): void {
  const sheet = new CSSStyleSheet();
  let text = "";
  let adopted = false;
  Object.defineProperty(element, "textContent", {
    configurable: true,
    get: () => text,
    set: (value: string | null) => {
      text = value ?? "";
      sheet.replaceSync(text);
      if (!adopted) {
        doc.adoptedStyleSheets = [...doc.adoptedStyleSheets, sheet];
        adopted = true;
      }
    },
  });
  // Drop the sheet when xterm removes the element itself (a few of its style elements go away with their
  // parent instead; those sheets stay adopted, which costs a few hundred bytes per closed terminal).
  const remove = element.remove.bind(element);
  element.remove = () => {
    remove();
    doc.adoptedStyleSheets = doc.adoptedStyleSheets.filter((s) => s !== sheet);
    adopted = false;
  };
}

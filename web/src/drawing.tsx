import { createEffect } from "solid-js";
import type { Shape } from "./lane";

const SVG = "http://www.w3.org/2000/svg";

function set(element: Element, name: string, value: string | number): void {
  if (element.getAttribute(name) !== String(value)) element.setAttribute(name, String(value));
}

/** Makes the children of `svg` the shapes, and touches only what is another one. */
function draw(svg: SVGSVGElement, shapes: readonly Shape[]): void {
  shapes.forEach((shape, i) => {
    let element = svg.children[i];
    if (element?.localName !== shape.is) {
      const next = document.createElementNS(SVG, shape.is);
      if (element) element.replaceWith(next);
      else svg.append(next);
      element = next;
    }
    set(element, "class", shape.c);
    if (shape.is === "path") {
      set(element, "d", shape.d);
      return;
    }
    set(element, "x", shape.x);
    set(element, "y", shape.y);
    if (shape.is === "rect") {
      set(element, "width", shape.w);
      set(element, "height", shape.h);
    } else if (element.textContent !== shape.text) {
      element.textContent = shape.text;
    }
  });
  while (svg.children.length > shapes.length) svg.lastElementChild!.remove();
}

/** A picture of what the row says in words, so a screen reader skips it. */
export function Lane(props: { width: number; height: number; shapes: () => readonly Shape[] }) {
  let svg!: SVGSVGElement;
  createEffect(
    () => props.shapes(),
    (shapes) => draw(svg, shapes),
  );
  return <svg class="lz" width={props.width} height={props.height} aria-hidden="true" ref={svg} />;
}

import { createContext } from "preact";
import { useContext } from "preact/hooks";
import type { Controller } from "../state/controller";
import type { AppState } from "../state/model";
import { useSelector } from "../state/store";

export const ControllerContext = createContext<Controller | null>(null);

export function useController(): Controller {
  const controller = useContext(ControllerContext);
  if (!controller) throw new Error("no controller");
  return controller;
}

export function useApp<T>(select: (s: AppState) => T): T {
  return useSelector(useController().store, select);
}

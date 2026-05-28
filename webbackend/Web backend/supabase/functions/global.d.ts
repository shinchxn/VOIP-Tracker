interface EdgeRuntimeStatic {
  waitUntil: (promise: Promise<any>) => void;
}

declare const EdgeRuntime: EdgeRuntimeStatic;

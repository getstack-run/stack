// A configuration object that is read from the environment when it is first built and can be read again.
//
// The engine's configuration (`env`) and every extension's are objects built from the environment. They are built as soon as
// their module loads, so a production boot with an unsafe combination stops there, before anything serves. `resetConfig()` makes
// every one of them read the environment again on its next access: a test process that boots the whole API for several files in
// a row (the end-to-end harness sets its own environment for each) calls it between files instead of loading every module again.
// Nothing in production calls it.

const resets: Array<() => void> = [];

export function resettableConfig<T extends object>(build: () => T): T {
  let cached: T = build();
  resets.push(() => {
    cached = build();
  });
  return new Proxy({} as T, {
    get: (_target, key) => Reflect.get(cached, key),
    has: (_target, key) => key in cached,
    ownKeys: () => Reflect.ownKeys(cached),
    // A test may set a value on the configuration for its own run; it lasts until the next reset.
    set: (_target, key, value) => Reflect.set(cached, key, value),
    deleteProperty: (_target, key) => Reflect.deleteProperty(cached, key),
    getOwnPropertyDescriptor: (_target, key) => {
      const descriptor = Reflect.getOwnPropertyDescriptor(cached, key);
      return descriptor === undefined ? undefined : { ...descriptor, configurable: true };
    },
  });
}

/** Every configuration object reads the environment again. Called by a test between two files that boot the API. */
export function resetConfig(): void {
  for (const reset of resets) reset();
}

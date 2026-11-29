import { Logger } from "../utils/Logger";

export class UnityUtils {
    /**
     * Wrapper around `klass::get_Instance`
     *
     * @returns The instance, or undefined if the getter is missing or returns null
     */
    static getInstance(klass: Il2Cpp.Class): Il2Cpp.Object | undefined {
        const instanceMethod = klass.tryMethod<Il2Cpp.Object>("get_Instance");
        if (!instanceMethod) {
            Logger.error(`[UnityUtils::getInstance] ${klass.name} is missing get_Instance`);
            return undefined;
        }

        const instance = instanceMethod.invoke();
        return instance.isNull() ? undefined : instance;
    }

    /**
     * Wrapper around `Il2Cpp.perform(block, "main")`
     *
     * Use this for Unity calls from `Java.scheduleOnMainThread` callbacks
     */
    static runInMain<T>(block: () => T | Promise<T>): Promise<T> {
        return Il2Cpp.perform(block, "main");
    }

    /**
     * Allocates an object with `klass.alloc()` and invokes `.ctor(...parameters)`
     *
     * @param parameters Arguments passed to `.ctor()`
     */
    static createInstance(klass: Il2Cpp.Class, ...parameters: Il2Cpp.Parameter.Type[]): Il2Cpp.Object {
        const instance = klass.alloc();
        instance.method(".ctor").invoke(...parameters);
        return instance;
    }
}

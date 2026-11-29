import { UnityUtils } from "../../../engine/UnityUtils";

/** `FG.Common.Singleton<T>` - Base class for game singletons */
export abstract class Singleton extends Il2Cpp.Object {
    /** `FG.Common.Singleton<T>` */
    static get class(): Il2Cpp.Class {
        // return (this._class ??= AssemblyHelper.assembly.class("ClassName");
        throw new Error(`You must override class in ${this.name}`);
    }

    static get instance(): Il2Cpp.Object | undefined {
        return UnityUtils.getInstance(this.class);
    }
}

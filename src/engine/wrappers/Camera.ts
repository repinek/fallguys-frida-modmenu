import { AssemblyHelper } from "../AssemblyHelper";

export class Camera extends Il2Cpp.Object {
    protected static _class: Il2Cpp.Class | null = null;

    /** `UnityEngine.Camera` */
    static get class(): Il2Cpp.Class {
        return (this._class ??= AssemblyHelper.CoreModule.class("UnityEngine.Camera"));
    }
}

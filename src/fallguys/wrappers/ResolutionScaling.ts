import { AssemblyHelper } from "../../engine/AssemblyHelper";

export class ResolutionScaling extends Il2Cpp.Object {
    protected static _class: Il2Cpp.Class | null = null;

    static get class(): Il2Cpp.Class {
        return (this._class ??= AssemblyHelper.MTFGClient.class("ResolutionScaling"));
    }

    set currentScaleFactor(value: number) {
        this.method<void>("set_CurrentScaleFactor", 1).invoke(value)
    }

    updateResolutionScaleStatus(): void {
        this.method<void>("UpdateResolutionScaleStatus", 0).invoke();
    }
}

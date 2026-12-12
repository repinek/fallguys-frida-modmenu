import { AssemblyHelper } from "../../engine/AssemblyHelper";
import { Camera } from "../../engine/wrappers/Camera";
import { UEObject } from "../../engine/wrappers/Object";
import { GlobalGameStateClient } from "../../fallguys/wrappers/FGClient/GlobalGameStateClient";
import { ResolutionScaling } from "../../fallguys/wrappers/ResolutionScaling";
import { Logger } from "../../utils/Logger";
import { ModSettings } from "../data/ModSettings";

export class GraphicsManager {
    private static GraphicsSettingsInstance: Il2Cpp.Class | Il2Cpp.Object | Il2Cpp.ValueType;

    static init(): void {
        const GraphicsSettings = AssemblyHelper.MTFGClient.class("FGClient.GraphicsSettings");

        // What a nightmare, but it's the only valid option here
        GraphicsSettings.method<number>("get_TargetFrameRate").implementation = this.getFramerateHook;
        // @ts-ignore
        GraphicsSettings.method<void>("set_TargetFrameRate", 1).implementation = this.setFramerateHook;
        // @ts-ignore
        GraphicsSettings.method<number>("get_ResolutionScale").implementation = this.getResolutionHook;
        // @ts-ignore
        GraphicsSettings.method<void>("set_ResolutionScale", 1).implementation = this.setResolutionHook;

        // @ts-ignore
        Camera.class.method("set_fieldOfView", 1).implementation = this.setFovHook;

        Logger.info("[GraphicsManager::init] Initialized");
    }

    private static getFramerateHook(): number {
        Logger.hook("get_TargetFrameRate called");
        return 1337; // litterally unlimited, because it's linked to the screen refresh rate (you can't set -1 or 0)
    }

    private static setFramerateHook(this: Il2Cpp.Object, fps: number): void {
        Logger.hook("set_TargetFrameRate called with args:", fps);
        return this.method<void>("set_TargetFrameRate", 1).invoke(1337);
    }

    private static getResolutionHook(this: Il2Cpp.Object): number {
        Logger.hook("get_ResolutionScale called");
        GraphicsManager.GraphicsSettingsInstance = this;
        return ModSettings.resolutionScale;
    }

    private static setResolutionHook(this: Il2Cpp.Object, scale: number): void {
        Logger.hook("set_ResolutionScale called with args:", scale);
        return this.method<void>("set_ResolutionScale", 1).invoke(ModSettings.resolutionScale);
    }

    private static setFovHook(this: Il2Cpp.Object, value: number): void {
        if (ModSettings.customFov) {
            value = ModSettings.fov;
        }
        return this.method<void>("set_fieldOfView", 1).invoke(value);
    }

    /** Wrapper over  */
    static changeResolutionScale(): void {
        if (!this.GraphicsSettingsInstance) return;

        const scale = ModSettings.resolutionScale;
        this.GraphicsSettingsInstance.method<void>("set_ResolutionScale", 1).invoke(scale);

        // prettier-ignore
        const instances = Array.from(
            UEObject.findObjectsOfType(ResolutionScaling.class.type.object, false),
            object => new ResolutionScaling(object)
        );

        if (instances.length > 0) {
            const instance = instances[0];
            instance.currentScaleFactor = scale;
            instance.updateResolutionScaleStatus();
        }
    }

    /** Wrapper over TouchSettings::showPlayerNames and SaveSettings() */
    static toggleNames(): void {
        const touchSettings = GlobalGameStateClient.instance?.playerProfile.touchSettings;
        if (touchSettings) {
            touchSettings.showPlayerNames = !touchSettings.showPlayerNames;
            touchSettings.saveSettings();
        }
    }
}

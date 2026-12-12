import { TouchSettings } from "./TouchSettings";

export class PlayerProfile extends Il2Cpp.Object {
    get touchSettings(): TouchSettings {
        return new TouchSettings(this.method<Il2Cpp.Object>("get_TouchSettings").invoke())
    }
}

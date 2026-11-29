import { Vector3 } from "./Vector3";

/** `UnityEngine.Rigidbody` */
export class Rigidbody extends Il2Cpp.Object {
    /** `UnityEngine.Rigidbody.set_isKinematic` */
    set isKinematic(value: boolean) {
        this.method<void>("set_isKinematic").invoke(value);
    }

    /** `UnityEngine.Rigidbody.set_position` */
    set position(value: Vector3) {
        this.method<void>("set_position").invoke(value);
    }
}

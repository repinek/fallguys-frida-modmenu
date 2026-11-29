// extends LevelEditorActiveObjectBase in original
/** `LevelEditorBubbleHandler` - Handles scoring bubble spawning in Creative rounds */
export class LevelEditorBubbleHandler extends Il2Cpp.Object {
    /** `LevelEditorBubbleHandler._spawned` */
    get spawned(): boolean {
        return this.field<boolean>("_spawned").value;
    }
}

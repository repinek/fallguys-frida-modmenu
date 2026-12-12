export class TouchSettings extends Il2Cpp.Object {
    set showPlayerNames(value: boolean) {
        this.method<void>("set_ShowPlayerNames", 1).invoke(value);
    }

    get showPlayerNames(): boolean {
        return this.method<boolean>("get_ShowPlayerNames").invoke();
    }

    saveSettings(): void {
        this.method<void>("SaveSettings").invoke();
    }
}

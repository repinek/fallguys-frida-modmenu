import Java from "frida-java-bridge";
import { sharedPreferences } from "frida-java-menu";

/** Class for managing a string value in SharedPreferences */
export class StringPreference {
    constructor(private readonly key: string) {}

    /** @returns The stored value, or undefined if no value is present in SharedPreferences */
    read(): string | undefined {
        let value: string | undefined = undefined;

        Java.performNow(() => {
            if (sharedPreferences.contains(this.key)) {
                value = sharedPreferences.getString(this.key);
            }
        });

        return value;
    }

    save(value: string) {
        Java.performNow(() => {
            sharedPreferences.putString(this.key, value);
        });
    }
}

// https://github.com/frida-packages/frida-java-bridge/issues/422
// https://github.com/frida-packages/frida-java-bridge/pull/424
/* global module */
module.exports = function (source) {
    const from = "ensureClassInitialized(env, classHandle);";
    const to = "if (!name.startsWith('[')) ensureClassInitialized(env, classHandle);";

    if (source.split(from).length !== 2) {
        throw new Error("frida-java-bridge changed: re-check the array-class fix");
    }

    return source.replace(from, to);
};

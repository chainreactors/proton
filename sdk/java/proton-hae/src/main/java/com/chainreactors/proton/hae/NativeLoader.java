package com.chainreactors.proton.hae;

import com.sun.jna.Native;

final class NativeLoader {

    static final String LIB_NAME = "proton-hae";
    static final String PATH_PROPERTY = "proton.hae.library.path";

    private NativeLoader() {}

    static ProtonHaELibrary load() {
        String explicit = System.getProperty(PATH_PROPERTY);
        if (explicit != null && !explicit.isEmpty()) {
            return Native.load(explicit, ProtonHaELibrary.class);
        }
        return Native.load(LIB_NAME, ProtonHaELibrary.class);
    }

    static ProtonHaELibrary load(String path) {
        return Native.load(path, ProtonHaELibrary.class);
    }
}

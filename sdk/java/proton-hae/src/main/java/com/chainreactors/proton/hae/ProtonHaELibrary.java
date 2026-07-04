package com.chainreactors.proton.hae;

import com.sun.jna.Library;
import com.sun.jna.Pointer;

interface ProtonHaELibrary extends Library {

    Pointer ProtonVersion();

    int ProtonNewScanner(String path);

    int ProtonLoadTemplate(byte[] data, int length);

    Pointer ProtonFindAll(int handle, byte[] data, int dataLen, String label, int flags);

    void ProtonFreeScanner(int handle);

    void ProtonFreeString(Pointer s);
}

package securevault.comun;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;

public final class AlmacenPkcs12 {
    private AlmacenPkcs12() {
    }

    public static KeyStore cargar(Path ruta, char[] contrasena)
            throws IOException, GeneralSecurityException {
        KeyStore almacen = KeyStore.getInstance("PKCS12");
        try (InputStream entrada = Files.newInputStream(ruta)) {
            almacen.load(entrada, contrasena);
        }
        return almacen;
    }
}

package securevault.comun;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;

public final class AlmacenPkcs12Comun {

    private static final String TIPO_ALMACEN = "PKCS12";

    private AlmacenPkcs12Comun() {
    }

    public static KeyStore cargarAlmacen(Path rutaAlmacen, char[] contrasena)
            throws IOException, GeneralSecurityException {
        KeyStore almacen = KeyStore.getInstance(TIPO_ALMACEN);
        try (InputStream entradaAlmacen = Files.newInputStream(rutaAlmacen)) {
            almacen.load(entradaAlmacen, contrasena);
        }
        return almacen;
    }
}

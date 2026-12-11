package securevault.comun;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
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

    public static KeyStore crearAlmacenVacio() throws IOException, GeneralSecurityException {
        KeyStore almacen = KeyStore.getInstance(TIPO_ALMACEN);
        almacen.load(null, null);
        return almacen;
    }

    /** Escribe el almacén en un archivo nuevo; nunca sobrescribe uno existente. */
    public static void guardarAlmacenNuevo(KeyStore almacen, Path rutaAlmacen, char[] contrasena)
            throws IOException, GeneralSecurityException {
        try (OutputStream salidaAlmacen = Files.newOutputStream(rutaAlmacen, StandardOpenOption.CREATE_NEW)) {
            almacen.store(salidaAlmacen, contrasena);
        }
    }
}

package securevault.cliente.dominio;

import java.nio.file.Path;
import java.util.Arrays;

public final class CredencialesAlmacen {

    private static final char CARACTER_NULO = '\0';

    private Path rutaAlmacen;
    private String alias;
    private char[] contrasena;

    public CredencialesAlmacen() {
    }

    public Path getRutaAlmacen() {
        return rutaAlmacen;
    }

    public void setRutaAlmacen(Path rutaAlmacen) {
        this.rutaAlmacen = rutaAlmacen;
    }

    public String getAlias() {
        return alias;
    }

    public void setAlias(String alias) {
        this.alias = alias;
    }

    public char[] getContrasena() {
        return contrasena;
    }

    public void setContrasena(char[] contrasena) {
        this.contrasena = contrasena;
    }

    public void borrarContrasena() {
        if (contrasena != null) {
            Arrays.fill(contrasena, CARACTER_NULO);
        }
    }
}

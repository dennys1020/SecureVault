package securevault.cliente.aplicacion;

import java.io.IOException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

final class RecursosVistaComun {

    private static final String BASE = "securevault/cliente/vista/";
    private static final String CARPETA_MODULO = "SecureVault-Cliente";
    private static final String CARPETA_RECURSOS = "resources";
    private static final String RAIZ_RUTA_CLASES = "/";
    private static final String RECURSO_NO_ENCONTRADO = "No se encontró el recurso JavaFX ";

    private RecursosVistaComun() {
    }

    static URL buscar(String nombre) throws IOException {
        Path ruta = Paths.get(BASE + nombre);
        Path desdeRaiz = Paths.get(CARPETA_MODULO, CARPETA_RECURSOS).resolve(ruta);
        if (Files.isRegularFile(desdeRaiz)) {
            return desdeRaiz.toUri().toURL();
        }
        Path desdeCliente = Paths.get(CARPETA_RECURSOS).resolve(ruta);
        if (Files.isRegularFile(desdeCliente)) {
            return desdeCliente.toUri().toURL();
        }
        URL empaquetado = RecursosVistaComun.class.getResource(RAIZ_RUTA_CLASES + BASE + nombre);
        if (empaquetado == null) {
            throw new IOException(RECURSO_NO_ENCONTRADO + BASE + nombre);
        }
        return empaquetado;
    }
}

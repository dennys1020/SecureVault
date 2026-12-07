package securevault.cliente.app;

import java.io.IOException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import javafx.scene.Scene;

final class RecursosVista {
    private static final String BASE = "securevault/cliente/vista/";

    private RecursosVista() { }

    static URL buscar(String nombre) throws IOException {
        // Durante el desarrollo, prioriza los recursos del proyecto sobre la salida del IDE.
        Path ruta = Paths.get(BASE + nombre);
        Path desdeRaiz = Paths.get("SecureVault-Cliente", "resources").resolve(ruta);
        if (Files.isRegularFile(desdeRaiz)) {
            return desdeRaiz.toUri().toURL();
        }
        Path desdeCliente = Paths.get("resources").resolve(ruta);
        if (Files.isRegularFile(desdeCliente)) {
            return desdeCliente.toUri().toURL();
        }
        URL empaquetado = RecursosVista.class.getResource("/" + BASE + nombre);
        if (empaquetado == null) {
            throw new IOException("No se encontró el recurso JavaFX " + BASE + nombre);
        }
        return empaquetado;
    }

    static void aplicarEstilos(Scene escena) throws IOException {
        String css = buscar("css/securevault.css").toExternalForm();
        if (!escena.getStylesheets().contains(css)) {
            escena.getStylesheets().add(css);
        }
    }
}

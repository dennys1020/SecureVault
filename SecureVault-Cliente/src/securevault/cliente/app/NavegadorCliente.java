package securevault.cliente.app;

import java.io.IOException;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import securevault.cliente.modelo.RolCliente;

/** Cambia la vista únicamente a partir de un rol validado por la capa de sesión. */
public final class NavegadorCliente {
    private NavegadorCliente() { }

    public static void mostrarRol(Stage escenario, RolCliente rol) throws IOException {
        if (escenario == null || rol == null) {
            throw new IllegalArgumentException("Se requiere escenario y rol validado.");
        }
        Parent raiz = FXMLLoader.load(RecursosVista.buscar(rol.getArchivoVista()));
        Scene escena = new Scene(raiz);
        RecursosVista.aplicarEstilos(escena);
        escenario.setTitle("SecureVault | " + rol.getNombreVisible());
        escenario.setScene(escena);
        escenario.show();
    }
}

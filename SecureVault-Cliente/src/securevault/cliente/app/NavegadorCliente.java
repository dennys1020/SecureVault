package securevault.cliente.app;

import java.io.IOException;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

import securevault.cliente.controlador.PanelRolController;
import securevault.cliente.modelo.RolCliente;
import securevault.cliente.red.SesionCliente;

public final class NavegadorCliente {
    private NavegadorCliente() {
    }

    public static void mostrarRol(Stage escenario, SesionCliente sesion)
            throws IOException {
        RolCliente rol = sesion.getRol();
        FXMLLoader cargador = new FXMLLoader(
                RecursosVista.buscar(rol.getArchivoVista()));
        Parent raiz = cargador.load();
        PanelRolController controlador = cargador.getController();
        controlador.iniciar(sesion);
        Scene escena = new Scene(raiz, escenario.getWidth(),
                escenario.getHeight());
        RecursosVista.aplicarEstilos(escena);
        escenario.setTitle("SecureVault | " + rol.getNombreVisible());
        escenario.setScene(escena);
        escenario.setOnHidden(evento -> controlador.liberarSesion());
        escenario.show();
    }

    public static void mostrarAcceso(Stage escenario) throws IOException {
        Parent raiz = FXMLLoader.load(RecursosVista.buscar("acceso.fxml"));
        Scene escena = new Scene(raiz, 1040, 680);
        RecursosVista.aplicarEstilos(escena);
        escenario.setOnHidden(null);
        escenario.setTitle("SecureVault | Cliente seguro");
        escenario.setMinWidth(900);
        escenario.setMinHeight(620);
        escenario.setScene(escena);
        escenario.show();
    }
}

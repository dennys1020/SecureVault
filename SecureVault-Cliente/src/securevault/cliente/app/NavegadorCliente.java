package securevault.cliente.app;

import java.io.IOException;
import java.util.Locale;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

import securevault.cliente.controlador.PanelRolController;
import securevault.cliente.red.SesionCliente;
import securevault.comun.Rol;

public final class NavegadorCliente {
    private NavegadorCliente() {
    }

    public static void mostrarRol(Stage escenario, SesionCliente sesion)
            throws IOException {
        Rol rol = sesion.getRol();
        String nombre = rol.name().toLowerCase(Locale.ROOT);
        FXMLLoader cargador = new FXMLLoader(
                RecursosVista.buscar("vista-" + nombre + ".fxml"));
        Parent raiz = cargador.load();
        PanelRolController controlador = cargador.getController();
        controlador.iniciar(sesion);
        Scene escena = new Scene(raiz, escenario.getWidth(),
                escenario.getHeight());
        RecursosVista.aplicarEstilos(escena);
        escenario.setTitle("SecureVault | " + rol.name().charAt(0) + nombre.substring(1));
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

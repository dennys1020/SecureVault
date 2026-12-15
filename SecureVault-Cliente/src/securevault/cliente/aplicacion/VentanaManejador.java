package securevault.cliente.aplicacion;

import java.io.IOException;
import java.util.Locale;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

import securevault.cliente.controlador.PanelRolControlador;
import securevault.cliente.servicio.SesionCliente;
import securevault.comun.Rol;

public final class VentanaManejador {

    private static final String VISTA_ACCESO = "Acceso.fxml";
    private static final String VISTA_PANEL_OPERADOR = "PanelOperador.fxml";
    private static final String VISTA_PANEL_AUTORIZADOR = "PanelAutorizador.fxml";
    private static final String VISTA_PANEL_AUDITOR = "PanelAuditor.fxml";
    private static final String TITULO_ACCESO = "SecureVault | Cliente seguro";
    private static final String PREFIJO_TITULO = "SecureVault | ";
    private static final double ANCHO_ACCESO = 1200;
    private static final double ALTO_ACCESO = 780;
    private static final double ANCHO_MINIMO = 1000;
    private static final double ALTO_MINIMO = 680;
    private static final int PRIMERA_LETRA = 0;
    private static final int SEGUNDA_LETRA = 1;

    private VentanaManejador() {
    }

    public static void navegarAAcceso(Stage escenario) throws IOException {
        Parent raiz = FXMLLoader.load(RecursosVistaComun.buscar(VISTA_ACCESO));
        escenario.setOnHidden(null);
        escenario.setTitle(TITULO_ACCESO);
        escenario.setMinWidth(ANCHO_MINIMO);
        escenario.setMinHeight(ALTO_MINIMO);
        escenario.setScene(new Scene(raiz, ANCHO_ACCESO, ALTO_ACCESO));
        escenario.centerOnScreen();
        escenario.show();
    }

    public static void navegarAPanelRol(Stage escenario, SesionCliente sesion) throws IOException {
        FXMLLoader cargador = new FXMLLoader(RecursosVistaComun.buscar(buscarVistaPanel(sesion.getRol())));
        Parent raiz = cargador.load();
        PanelRolControlador controlador = cargador.getController();
        controlador.iniciar(sesion);
        escenario.setTitle(PREFIJO_TITULO + nombrarRol(sesion.getRol()));
        escenario.setScene(new Scene(raiz, escenario.getWidth(), escenario.getHeight()));
        escenario.setOnHidden(evento -> controlador.liberarSesion());
        escenario.show();
    }

    private static String buscarVistaPanel(Rol rol) {
        switch (rol) {
            case OPERADOR:
                return VISTA_PANEL_OPERADOR;
            case AUTORIZADOR:
                return VISTA_PANEL_AUTORIZADOR;
            case AUDITOR:
                return VISTA_PANEL_AUDITOR;
            default:
                throw new IllegalArgumentException(rol.getCodigo());
        }
    }

    private static String nombrarRol(Rol rol) {
        String codigo = rol.getCodigo();
        return codigo.charAt(PRIMERA_LETRA) + codigo.substring(SEGUNDA_LETRA).toLowerCase(Locale.ROOT);
    }
}

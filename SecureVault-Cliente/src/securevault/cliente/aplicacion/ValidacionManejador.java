package securevault.cliente.aplicacion;

import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.layout.Region;
import javafx.scene.paint.Color;
import javafx.stage.Window;

public final class ValidacionManejador {

    private static final Color COLOR_ERROR = Color.web("#994334");
    private static final Color COLOR_EXITO = Color.web("#2f6b3a");
    private static final Color COLOR_INFORMACION = Color.web("#24405c");
    private static final String TITULO_ALERTA = "SecureVault";
    private static final String ESTILO_ALERTA = "-fx-font-size: 16px;";
    private static final double ANCHO_MINIMO_ALERTA = 460;

    private ValidacionManejador() {
    }

    public static void mostrarError(Label etiquetaEstado, String mensaje) {
        mostrar(etiquetaEstado, mensaje, COLOR_ERROR);
    }

    public static void mostrarExito(Label etiquetaEstado, String mensaje) {
        mostrar(etiquetaEstado, mensaje, COLOR_EXITO);
    }

    public static void mostrarInformacion(Label etiquetaEstado, String mensaje) {
        mostrar(etiquetaEstado, mensaje, COLOR_INFORMACION);
    }

    /** Muestra el error en una ventana modal centrada sobre la ventana propietaria, con letra grande. */
    public static void mostrarAlertaError(Window propietario, String encabezado, String mensaje) {
        Alert alerta = new Alert(Alert.AlertType.ERROR, mensaje, ButtonType.OK);
        alerta.initOwner(propietario);
        alerta.setTitle(TITULO_ALERTA);
        alerta.setHeaderText(encabezado);
        alerta.getDialogPane().setStyle(ESTILO_ALERTA);
        alerta.getDialogPane().setMinWidth(ANCHO_MINIMO_ALERTA);
        alerta.getDialogPane().setMinHeight(Region.USE_PREF_SIZE);
        alerta.showAndWait();
    }

    private static void mostrar(Label etiquetaEstado, String mensaje, Color color) {
        etiquetaEstado.setTextFill(color);
        etiquetaEstado.setText(mensaje);
    }
}

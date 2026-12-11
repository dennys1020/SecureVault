package securevault.cliente.aplicacion;

import javafx.scene.control.Label;
import javafx.scene.paint.Color;

public final class ValidacionManejador {

    private static final Color COLOR_ERROR = Color.web("#994334");
    private static final Color COLOR_EXITO = Color.web("#2f6b3a");
    private static final Color COLOR_INFORMACION = Color.web("#24405c");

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

    private static void mostrar(Label etiquetaEstado, String mensaje, Color color) {
        etiquetaEstado.setTextFill(color);
        etiquetaEstado.setText(mensaje);
    }
}

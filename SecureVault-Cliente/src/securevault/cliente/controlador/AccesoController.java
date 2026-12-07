package securevault.cliente.controlador;

import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import securevault.cliente.componente.CampoSecreto;

/** Controla la validación local de los campos de acceso. */
public final class AccesoController {
    private static final int LONGITUD_PIN = 6;

    @FXML private TextField usuarioField;
    @FXML private CampoSecreto contrasenaField;
    @FXML private CampoSecreto pinField;
    @FXML private Label estadoAcceso;

    @FXML
    private void initialize() {
        pinField.setMaxLength(LONGITUD_PIN);
        pinField.setNumericOnly(true);
    }

    @FXML
    private void validarAcceso() {
        try {
            if (usuarioField == null || usuarioField.getText() == null || usuarioField.getText().trim().isEmpty()) {
                estadoAcceso.setText("Escribe tu usuario.");
                return;
            }
            if (contrasenaField == null || contrasenaField.estaVacio()) {
                estadoAcceso.setText("Escribe la contraseña.");
                return;
            }
            if (pinField == null || pinField.longitud() != LONGITUD_PIN) {
                estadoAcceso.setText("El PIN/MFA debe contener seis dígitos.");
                return;
            }
            estadoAcceso.setText("Autenticación pendiente: el cliente aún no está conectado al proxy.");
        } finally {
            if (pinField != null) pinField.limpiar();
            if (contrasenaField != null) contrasenaField.limpiar();
        }
    }
}
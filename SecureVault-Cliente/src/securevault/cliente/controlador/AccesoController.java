package securevault.cliente.controlador;

import java.io.IOException;

import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.stage.Stage;

import securevault.cliente.app.NavegadorCliente;
import securevault.cliente.componente.CampoSecreto;
import securevault.cliente.componente.TecladoTexto;
import securevault.cliente.componente.TecladoVirtual;
import securevault.cliente.red.AccesoProxy;
import securevault.cliente.red.SesionCliente;
import securevault.comun.ExcepcionSeguridad;
import securevault.comun.ExcepcionValidacion;
import securevault.comun.RegistroOperaciones;

public final class AccesoController {
    @FXML
    private TextField usuarioField;
    @FXML
    private CampoSecreto contrasenaField;
    @FXML
    private Label estadoAcceso;
    @FXML
    private Button botonAcceso;
    @FXML
    private TecladoVirtual tecladoPin;

    @FXML
    private Button tecladoUsuario;
    @FXML
    private Button tecladoContrasena;

    @FXML
    private void initialize() {
        tecladoUsuario.disableProperty().bind(botonAcceso.disableProperty());
        tecladoContrasena.disableProperty().bind(botonAcceso.disableProperty());
    }

    @FXML
    private void abrirTecladoUsuario() {
        TecladoTexto.mostrar(usuarioField, "Usuario");
    }

    @FXML
    private void abrirTecladoContrasena() {
        TecladoTexto.mostrar(contrasenaField, "Contraseña");
    }

    @FXML
    private void validarAcceso() {
        String usuario = usuarioField.getText().trim();
        if (usuario.isEmpty()) {
            estadoAcceso.setText("Escribe tu usuario.");
            return;
        }
        if (contrasenaField.estaVacio()) {
            estadoAcceso.setText("Escribe la contraseña.");
            return;
        }
        if (!tecladoPin.estaCompleto()) {
            estadoAcceso.setText("El PIN debe contener seis dígitos.");
            return;
        }

        char[] contrasena = contrasenaField.consumir();
        char[] pin = tecladoPin.consumir();
        Task<SesionCliente> acceso = new Task<SesionCliente>() {
            @Override
            protected SesionCliente call() throws IOException {
                return AccesoProxy.autenticar(usuario, contrasena, pin);
            }
        };
        estadoAcceso.setText("Verificando acceso…");
        botonAcceso.setDisable(true);
        tecladoPin.setDisable(true);
        acceso.setOnSucceeded(evento -> {
            botonAcceso.setDisable(false);
            tecladoPin.setDisable(false);
            try {
                Stage escenario = (Stage) botonAcceso.getScene().getWindow();
                NavegadorCliente.mostrarRol(escenario, acceso.getValue());
                RegistroOperaciones.evento("LOGIN", "EXITO "
                        + acceso.getValue().getRol().name());
            } catch (IOException | RuntimeException e) {
                acceso.getValue().close();
                RegistroOperaciones.error("ABRIR_VISTA", e);
                estadoAcceso.setText(
                        "Acceso validado. No se pudo abrir la pantalla.");
            }
        });
        acceso.setOnFailed(evento -> {
            botonAcceso.setDisable(false);
            tecladoPin.setDisable(false);
            Throwable error = acceso.getException();
            if (error instanceof ExcepcionValidacion
                    || error instanceof ExcepcionSeguridad) {
                RegistroOperaciones.aviso("LOGIN",
                        "RECHAZO " + error.getClass().getSimpleName());
                estadoAcceso.setText(error.getMessage());
            } else if (error instanceof IOException) {
                RegistroOperaciones.error("LOGIN", error);
                estadoAcceso.setText(
                        "No se pudo comunicar con el proxy de SecureVault.");
            } else {
                RegistroOperaciones.error("LOGIN", error);
                estadoAcceso.setText(
                        "No se pudo procesar el inicio de sesión.");
            }
        });
        Thread hilo = new Thread(acceso, "securevault-login");
        hilo.setDaemon(true);
        hilo.start();
    }
}

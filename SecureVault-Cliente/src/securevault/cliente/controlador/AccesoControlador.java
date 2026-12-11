package securevault.cliente.controlador;

import java.io.IOException;
import java.util.logging.Level;
import java.util.logging.Logger;

import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.stage.Stage;

import securevault.cliente.aplicacion.ValidacionManejador;
import securevault.cliente.aplicacion.VentanaManejador;
import securevault.cliente.componente.BotonConResalte;
import securevault.cliente.componente.CampoSecreto;
import securevault.cliente.componente.TecladoTexto;
import securevault.cliente.componente.TecladoVirtual;
import securevault.cliente.servicio.AccesoProxyServicio;
import securevault.cliente.servicio.SesionCliente;
import securevault.comun.RegistroOperacionesComun;
import securevault.comun.ValidacionExcepcion;
import securevault.comun.ViolacionSeguridadExcepcion;

public final class AccesoControlador {

    private static final Logger REGISTRADOR = Logger.getLogger(AccesoControlador.class.getName());
    private static final String ACCION_LOGIN = "LOGIN";
    private static final String ACCION_ABRIR_VISTA = "ABRIR_VISTA";
    private static final String LOGIN_EXITOSO = "LOGIN | EXITO {0}";
    private static final String LOGIN_RECHAZADO = "LOGIN | RECHAZO {0}";
    private static final String NOMBRE_HILO = "securevault-login";
    private static final String CAMPO_USUARIO = "Usuario";
    private static final String CAMPO_CONTRASENA = "Contraseña";
    private static final String USUARIO_FALTANTE = "Escribe tu usuario.";
    private static final String CONTRASENA_FALTANTE = "Escribe la contraseña.";
    private static final String PIN_INCOMPLETO = "El PIN debe contener seis dígitos.";
    private static final String VERIFICANDO = "Verificando acceso…";
    private static final String VISTA_NO_ABIERTA = "Acceso validado. No se pudo abrir la pantalla.";
    private static final String PROXY_SIN_RESPUESTA = "No se pudo comunicar con el proxy de SecureVault.";
    private static final String ACCESO_NO_PROCESADO = "No se pudo procesar el inicio de sesión.";

    @FXML private TextField campoTextoUsuario;
    @FXML private CampoSecreto campoSecretoContrasena;
    @FXML private Label etiquetaEstado;
    @FXML private BotonConResalte botonConResalteAcceso;
    @FXML private TecladoVirtual tecladoVirtualPin;
    @FXML private Button botonTecladoUsuario;
    @FXML private Button botonTecladoContrasena;

    @FXML
    private void initialize() {
        botonTecladoUsuario.disableProperty().bind(botonConResalteAcceso.disableProperty());
        botonTecladoContrasena.disableProperty().bind(botonConResalteAcceso.disableProperty());
    }

    @FXML
    private void manejarAbrirTecladoUsuario() {
        TecladoTexto.mostrar(campoTextoUsuario, CAMPO_USUARIO);
    }

    @FXML
    private void manejarAbrirTecladoContrasena() {
        TecladoTexto.mostrar(campoSecretoContrasena, CAMPO_CONTRASENA);
    }

    @FXML
    private void manejarValidarAcceso() {
        String nombreUsuario = campoTextoUsuario.getText().trim();
        if (!esFormularioCompleto(nombreUsuario)) {
            return;
        }
        char[] contrasena = campoSecretoContrasena.consumir();
        char[] pin = tecladoVirtualPin.consumir();
        Task<SesionCliente> tareaAcceso = new Task<SesionCliente>() {
            @Override
            protected SesionCliente call() throws IOException {
                return AccesoProxyServicio.autenticar(nombreUsuario, contrasena, pin);
            }
        };
        ValidacionManejador.mostrarInformacion(etiquetaEstado, VERIFICANDO);
        bloquearFormulario(true);
        tareaAcceso.setOnSucceeded(evento -> abrirPanel(tareaAcceso.getValue()));
        tareaAcceso.setOnFailed(evento -> mostrarFallo(tareaAcceso.getException()));
        Thread hilo = new Thread(tareaAcceso, NOMBRE_HILO);
        hilo.setDaemon(true);
        hilo.start();
    }

    private boolean esFormularioCompleto(String nombreUsuario) {
        if (nombreUsuario.isEmpty()) {
            ValidacionManejador.mostrarError(etiquetaEstado, USUARIO_FALTANTE);
            return false;
        }
        if (campoSecretoContrasena.estaVacio()) {
            ValidacionManejador.mostrarError(etiquetaEstado, CONTRASENA_FALTANTE);
            return false;
        }
        if (!tecladoVirtualPin.estaCompleto()) {
            ValidacionManejador.mostrarError(etiquetaEstado, PIN_INCOMPLETO);
            return false;
        }
        return true;
    }

    private void abrirPanel(SesionCliente sesion) {
        bloquearFormulario(false);
        try {
            Stage escenario = (Stage) botonConResalteAcceso.getScene().getWindow();
            VentanaManejador.navegarAPanelRol(escenario, sesion);
            REGISTRADOR.log(Level.INFO, LOGIN_EXITOSO, sesion.getRol().getCodigo());
        } catch (IOException | RuntimeException e) {
            sesion.close();
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, ACCION_ABRIR_VISTA, e);
            ValidacionManejador.mostrarError(etiquetaEstado, VISTA_NO_ABIERTA);
        }
    }

    private void mostrarFallo(Throwable error) {
        bloquearFormulario(false);
        boolean esRechazo = error instanceof ValidacionExcepcion || error instanceof ViolacionSeguridadExcepcion;
        if (esRechazo) {
            REGISTRADOR.log(Level.WARNING, LOGIN_RECHAZADO, error.getClass().getSimpleName());
            ValidacionManejador.mostrarError(etiquetaEstado, error.getMessage());
        } else {
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, ACCION_LOGIN, error);
            String mensaje = error instanceof IOException ? PROXY_SIN_RESPUESTA : ACCESO_NO_PROCESADO;
            ValidacionManejador.mostrarError(etiquetaEstado, mensaje);
        }
    }

    private void bloquearFormulario(boolean estaBloqueado) {
        botonConResalteAcceso.setDisable(estaBloqueado);
        tecladoVirtualPin.setDisable(estaBloqueado);
    }
}

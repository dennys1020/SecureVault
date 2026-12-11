package securevault.cliente.controlador;

import java.io.IOException;
import java.util.concurrent.Callable;
import java.util.function.Consumer;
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

/**
 * Acceso en dos pasos: usuario y contraseña piden un código de un solo uso que llega por correo,
 * y ese código se escribe con el teclado virtual para obtener la sesión.
 */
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
    private static final String CODIGO_INCOMPLETO = "Escribe los seis dígitos del código que llegó a tu correo.";
    private static final String ENVIANDO_CODIGO = "Verificando la contraseña y enviando el código…";
    private static final String CODIGO_ENVIADO = "Enviamos un código a %s. Escríbelo con el teclado numérico.";
    private static final String VERIFICANDO = "Verificando acceso…";
    private static final String VISTA_NO_ABIERTA = "Acceso validado. No se pudo abrir la pantalla.";
    private static final String PROXY_SIN_RESPUESTA = "No se pudo comunicar con el proxy de SecureVault.";
    private static final String ACCESO_NO_PROCESADO = "No se pudo procesar el inicio de sesión.";

    @FXML private TextField campoTextoUsuario;
    @FXML private CampoSecreto campoSecretoContrasena;
    @FXML private Label etiquetaEstado;
    @FXML private BotonConResalte botonConResalteAcceso;
    @FXML private Button botonEnviarCodigo;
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
    private void manejarEnviarCodigo() {
        String nombreUsuario = campoTextoUsuario.getText().trim();
        if (validar(!nombreUsuario.isEmpty(), USUARIO_FALTANTE)
                && validar(!campoSecretoContrasena.estaVacio(), CONTRASENA_FALTANTE)) {
            char[] contrasena = campoSecretoContrasena.consumir();
            tecladoVirtualPin.limpiarPin();
            ejecutarEnSegundoPlano(ENVIANDO_CODIGO,
                    () -> AccesoProxyServicio.solicitarCodigoAcceso(nombreUsuario, contrasena),
                    correoEnmascarado -> ValidacionManejador.mostrarExito(etiquetaEstado,
                            String.format(CODIGO_ENVIADO, correoEnmascarado)));
        }
    }

    @FXML
    private void manejarValidarAcceso() {
        String nombreUsuario = campoTextoUsuario.getText().trim();
        if (validar(!nombreUsuario.isEmpty(), USUARIO_FALTANTE)
                && validar(tecladoVirtualPin.estaCompleto(), CODIGO_INCOMPLETO)) {
            char[] codigo = tecladoVirtualPin.consumir();
            ejecutarEnSegundoPlano(VERIFICANDO, () -> AccesoProxyServicio.autenticar(nombreUsuario, codigo),
                    this::abrirPanel);
        }
    }

    private boolean validar(boolean esValido, String mensajeError) {
        if (!esValido) {
            ValidacionManejador.mostrarError(etiquetaEstado, mensajeError);
        }
        return esValido;
    }

    private <T> void ejecutarEnSegundoPlano(String mensajeEspera, Callable<T> operacion, Consumer<T> alTerminar) {
        Task<T> tarea = new Task<T>() {
            @Override
            protected T call() throws Exception {
                return operacion.call();
            }
        };
        ValidacionManejador.mostrarInformacion(etiquetaEstado, mensajeEspera);
        bloquearFormulario(true);
        tarea.setOnSucceeded(evento -> {
            bloquearFormulario(false);
            alTerminar.accept(tarea.getValue());
        });
        tarea.setOnFailed(evento -> mostrarFallo(tarea.getException()));
        Thread hilo = new Thread(tarea, NOMBRE_HILO);
        hilo.setDaemon(true);
        hilo.start();
    }

    private void abrirPanel(SesionCliente sesion) {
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
        botonEnviarCodigo.setDisable(estaBloqueado);
        tecladoVirtualPin.setDisable(estaBloqueado);
    }
}

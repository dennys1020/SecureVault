package securevault.cliente.controlador;

import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

import javafx.beans.binding.BooleanBinding;
import javafx.beans.property.BooleanProperty;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.stage.Window;

import securevault.cliente.aplicacion.ValidacionManejador;
import securevault.cliente.aplicacion.VentanaManejador;
import securevault.cliente.dominio.FilaVista;
import securevault.cliente.servicio.OperacionesClienteServicio;
import securevault.cliente.servicio.SesionCliente;
import securevault.comun.AccionPermitida;
import securevault.comun.RegistroOperacionesComun;
import securevault.comun.ValidacionExcepcion;
import securevault.comun.ViolacionSeguridadExcepcion;

public abstract class PanelRolControlador {

    protected static final String VACIO = "";

    private static final Logger REGISTRADOR = Logger.getLogger(PanelRolControlador.class.getName());
    private static final String ACCION_ABRIR_ACCESO = "ABRIR_ACCESO";
    private static final String REVOCACION_NO_CONFIRMADA = "LOGOUT | REVOCACION_NO_CONFIRMADA {0}";
    private static final String HILO_OPERACION = "securevault-operacion";
    private static final String HILO_LIMPIEZA = "securevault-limpiar-sesion";
    private static final String ID_ETIQUETA_ESTADO_ACCESO = "#etiquetaEstado";
    private static final double ESPACIO_DIALOGO = 10;
    private static final double ANCHO_DIALOGO = 440;
    private static final double ESPACIO_FILA = 6;
    private static final String BOTON_EXAMINAR = "Examinar…";
    private static final String SIN_REGISTROS = "Sin registros.";
    private static final String REGISTROS_RECIBIDOS = "Registros recibidos: ";
    private static final String PROCESANDO = "Procesando…";
    private static final String LLAVE_LOCAL_INVALIDA =
            "No se pudo firmar en este equipo.";
    private static final String FALLA_RED_O_ARCHIVO = "No se pudo completar la operación de red o de archivo.";
    private static final String FALLA_OPERACION = "No se pudo completar la operación.";
    private static final String REVOCACION_SIN_CONFIRMAR = "Sesión local cerrada. Revocación sin confirmar.";
    private static final String OPERACION_NO_COMPLETADA = "La operación no se completó";

    @FXML protected VBox cajaVerticalPanel;
    @FXML protected Label etiquetaUsuario;
    @FXML protected Label etiquetaEstado;
    @FXML protected ListView<FilaVista> listaFilas;
    @FXML protected TextArea areaTextoDetalle;

    protected SesionCliente sesion;
    protected OperacionesClienteServicio operaciones;

    private final BooleanProperty operacionEnCurso = new SimpleBooleanProperty(false);


    public void iniciar(SesionCliente sesionActiva) {
        sesion = sesionActiva;
        operaciones = new OperacionesClienteServicio(sesion);
        etiquetaUsuario.setText(sesion.getNombreUsuario());
        listaFilas.getSelectionModel().selectedItemProperty()
                .addListener((observable, filaAnterior, fila) -> cambiarSeleccion(fila));
    }

    public void liberarSesion() {
        Thread hilo = new Thread(sesion::close, HILO_LIMPIEZA);
        hilo.setDaemon(true);
        hilo.start();
    }

    @FXML
    protected void manejarCerrarSesion() {
        ejecutar(AccionPermitida.LOGOUT, this::cerrarSesionRemota, this::volverAAcceso);
    }

    protected void cambiarSeleccion(FilaVista fila) {
        areaTextoDetalle.setText(fila == null ? VACIO : fila.getDetalle());
    }

    protected void limpiarFilas() {
        listaFilas.getItems().clear();
        areaTextoDetalle.clear();
    }

    protected void mostrarFilas(List<FilaVista> filas) {
        listaFilas.getItems().setAll(filas);
        String mensaje = filas.isEmpty() ? SIN_REGISTROS : REGISTROS_RECIBIDOS + filas.size();
        ValidacionManejador.mostrarExito(etiquetaEstado, mensaje);
    }

    protected <T> void ejecutar(AccionPermitida accion, Callable<T> operacion, Consumer<T> alCompletar) {
        Task<T> tarea = new Task<T>() {
            @Override
            protected T call() throws Exception {
                return operacion.call();
            }
        };
        Parent raiz = cajaVerticalPanel.getScene().getRoot();
        raiz.setDisable(true);
        operacionEnCurso.set(true);
        ValidacionManejador.mostrarInformacion(etiquetaEstado, PROCESANDO);
        tarea.setOnSucceeded(evento -> {
            raiz.setDisable(false);
            operacionEnCurso.set(false);
            alCompletar.accept(tarea.getValue());
        });
        tarea.setOnFailed(evento -> {
            raiz.setDisable(false);
            operacionEnCurso.set(false);
            Throwable error = tarea.getException();
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, accion.getCodigo(), error);
            String mensaje = describirFallo(error);
            ValidacionManejador.mostrarError(etiquetaEstado, mensaje);
            ValidacionManejador.mostrarAlertaError(raiz.getScene().getWindow(), OPERACION_NO_COMPLETADA, mensaje);
        });
        Thread hilo = new Thread(tarea, HILO_OPERACION);
        hilo.setDaemon(true);
        hilo.start();
    }

    protected Dialog<ButtonType> crearDialogo(String titulo, Node... campos) {
        Dialog<ButtonType> dialogo = new Dialog<>();
        dialogo.initOwner(cajaVerticalPanel.getScene().getWindow());
        dialogo.setTitle(titulo);
        VBox cajaVerticalContenido = new VBox(ESPACIO_DIALOGO, campos);
        cajaVerticalContenido.setPrefWidth(ANCHO_DIALOGO);
        dialogo.getDialogPane().setContent(cajaVerticalContenido);
        dialogo.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        return dialogo;
    }

    protected HBox crearSelectorArchivo(TextField campoTextoRuta, String titulo) {
        Button botonExaminar = new Button(BOTON_EXAMINAR);
        botonExaminar.setOnAction(evento -> {
            FileChooser selector = new FileChooser();
            selector.setTitle(titulo);
            File archivo = selector.showOpenDialog(
                    cajaVerticalPanel.getScene().getWindow());
            if (archivo != null) {
                campoTextoRuta.setText(archivo.getAbsolutePath());
            }
        });
        HBox.setHgrow(campoTextoRuta, Priority.ALWAYS);
        return new HBox(ESPACIO_FILA, campoTextoRuta, botonExaminar);
    }

    protected void exigirCampos(Dialog<ButtonType> dialogo, BooleanBinding estaIncompleto) {
        getBotonAceptar(dialogo).disableProperty().bind(estaIncompleto.or(operacionEnCurso));
    }

    /** Al presionar Aceptar ejecuta la acción sin cerrar el diálogo; la acción decide cuándo cerrarlo. */
    protected static void aceptarSinCerrar(Dialog<ButtonType> dialogo, Runnable alAceptar) {
        getBotonAceptar(dialogo).addEventFilter(ActionEvent.ACTION, evento -> {
            evento.consume();
            alAceptar.run();
        });
    }

    protected static void mostrarErrorEnDialogo(Dialog<ButtonType> dialogo, String encabezado, String mensaje) {
        Window ventanaDialogo = dialogo.getDialogPane().getScene().getWindow();
        ValidacionManejador.mostrarAlertaError(ventanaDialogo, encabezado, mensaje);
    }

    protected static Button getBotonAceptar(Dialog<ButtonType> dialogo) {
        return (Button) dialogo.getDialogPane().lookupButton(ButtonType.OK);
    }

    protected static boolean fueAceptado(Dialog<ButtonType> dialogo) {
        Optional<ButtonType> respuesta = dialogo.showAndWait();
        return respuesta.isPresent() && respuesta.get() == ButtonType.OK;
    }

    protected static TextField crearCampo(String indicacion) {
        TextField campoTexto = new TextField();
        campoTexto.setPromptText(indicacion);
        return campoTexto;
    }

    private boolean cerrarSesionRemota() {
        try {
            sesion.cerrarSesion();
            return true;
        } catch (IOException | RuntimeException e) {
            REGISTRADOR.log(Level.WARNING, REVOCACION_NO_CONFIRMADA, e.getClass().getSimpleName());
            return false;
        }
    }

    private void volverAAcceso(boolean estaRevocada) {
        Stage escenario = (Stage) cajaVerticalPanel.getScene().getWindow();
        try {
            VentanaManejador.navegarAAcceso(escenario);
            if (!estaRevocada) {
                Label etiquetaEstadoAcceso = (Label) escenario.getScene().lookup(ID_ETIQUETA_ESTADO_ACCESO);
                ValidacionManejador.mostrarError(etiquetaEstadoAcceso, REVOCACION_SIN_CONFIRMAR);
            }
        } catch (IOException | RuntimeException e) {
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, ACCION_ABRIR_ACCESO, e);
            escenario.close();
        }
    }

    protected static String describirFallo(Throwable error) {
        boolean esRechazo = error instanceof ValidacionExcepcion || error instanceof ViolacionSeguridadExcepcion;
        if (esRechazo) {
            return error.getMessage();
        }
        if (error instanceof GeneralSecurityException) {
            return LLAVE_LOCAL_INVALIDA;
        }
        return error instanceof IOException ? FALLA_RED_O_ARCHIVO : FALLA_OPERACION;
    }
}

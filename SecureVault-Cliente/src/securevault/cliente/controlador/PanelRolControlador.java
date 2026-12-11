package securevault.cliente.controlador;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.logging.Level;
import java.util.logging.Logger;

import javafx.beans.binding.BooleanBinding;
import javafx.concurrent.Task;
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

import securevault.cliente.aplicacion.ValidacionManejador;
import securevault.cliente.aplicacion.VentanaManejador;
import securevault.cliente.componente.CampoSecreto;
import securevault.cliente.componente.TecladoTexto;
import securevault.cliente.dominio.CredencialesAlmacen;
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
    private static final String ACCION_CONFIGURAR_LLAVE = "CONFIGURAR_LLAVE";
    private static final String ACCION_ABRIR_ACCESO = "ABRIR_ACCESO";
    private static final String ACCION_GENERAR_ALMACEN = "GENERAR_ALMACEN";
    private static final String LLAVE_CONFIGURADA = "CONFIGURAR_LLAVE | EXITO";
    private static final String REVOCACION_NO_CONFIRMADA = "LOGOUT | REVOCACION_NO_CONFIRMADA {0}";
    private static final String HILO_OPERACION = "securevault-operacion";
    private static final String HILO_LIMPIEZA = "securevault-limpiar-sesion";
    private static final String ID_ETIQUETA_ESTADO_ACCESO = "#etiquetaEstado";
    private static final double ESPACIO_DIALOGO = 10;
    private static final double ANCHO_DIALOGO = 440;
    private static final double ESPACIO_FILA = 6;
    private static final String SEPARADOR_DETALLE = " · ";
    private static final String TITULO_ALMACEN = "Seleccionar almacén local";
    private static final String TITULO_SELECTOR_ALMACEN = "Seleccionar almacén PKCS12";
    private static final String TITULO_REGISTRAR_LLAVE = "Registrar llave pública";
    private static final String TITULO_GENERAR_ALMACEN = "Generar almacén PKCS12";
    private static final String TITULO_SELECTOR_NUEVO_ALMACEN = "Guardar almacén PKCS12";
    private static final String EXPLICACION_GENERAR_ALMACEN = "Se generará tu par de llaves RSA en este equipo "
            + "y se registrará la llave pública en el servidor. La llave privada nunca sale de tu computadora.";
    private static final String INDICACION_CONFIRMAR_CONTRASENA = "Confirma la contraseña del almacén";
    private static final String DESCRIPCION_FILTRO_ALMACEN = "Almacén PKCS12 (*.p12)";
    private static final String PATRON_FILTRO_ALMACEN = "*.p12";
    private static final String EXTENSION_ALMACEN = ".p12";
    private static final String PROPIEDAD_CARPETA_USUARIO = "user.home";
    private static final String ALIAS_PREDETERMINADO = "firma";
    private static final int LONGITUD_MINIMA_CONTRASENA_ALMACEN = 8;
    private static final char CARACTER_NULO = '\0';
    private static final String INDICACION_RUTA_ALMACEN = "Ruta al archivo PKCS12";
    private static final String INDICACION_ALIAS = "Alias de la llave RSA";
    private static final String INDICACION_CONTRASENA_ALMACEN = "Contraseña del almacén PKCS12";
    private static final String CAMPO_CONTRASENA_ALMACEN = "Contraseña del almacén";
    private static final String ETIQUETA_ALMACEN = "Almacén: ";
    private static final String ETIQUETA_ALIAS = " · Alias: ";
    private static final String BOTON_EXAMINAR = "Examinar…";
    private static final String BOTON_TECLADO = "Teclado virtual";
    private static final String TEXTO_ACCESIBLE_TECLADO = "Teclado virtual para contraseña del almacén";
    private static final String ALMACEN_INCOMPLETO = "Indica la ruta y el alias del almacén.";
    private static final String ALMACEN_SELECCIONADO = "Almacén local seleccionado.";
    private static final String RUTA_ALMACEN_INVALIDA = "La ruta del almacén no es válida.";
    private static final String LLAVE_REGISTRADA = "Llave pública registrada.";
    private static final String ALMACEN_GENERADO = "Almacén generado y llave pública registrada.";
    private static final String CONTRASENAS_DISTINTAS = "Las contraseñas no coinciden.";
    private static final String ALMACEN_YA_EXISTE =
            "Ya existe un archivo en esa ruta. Elige otra o usa «Usar almacén PKCS12».";
    private static final String LLAVE_PENDIENTE = "Llave pública pendiente";
    private static final String SIN_ALMACEN = "Sin almacén local seleccionado";
    private static final String ALMACEN_FALTANTE = "Selecciona tu almacén PKCS12 y su alias.";
    private static final String LLAVE_SIN_REGISTRAR = "Registra tu llave pública antes de firmar.";
    private static final String SIN_REGISTROS = "Sin registros.";
    private static final String REGISTROS_RECIBIDOS = "Registros recibidos: ";
    private static final String PROCESANDO = "Procesando…";
    private static final String LLAVE_LOCAL_INVALIDA =
            "No se pudo usar la llave local. Revisa la contraseña y el alias.";
    private static final String FALLA_RED_O_ARCHIVO = "No se pudo completar la operación de red o de archivo.";
    private static final String FALLA_OPERACION = "No se pudo completar la operación.";
    private static final String REVOCACION_SIN_CONFIRMAR = "Sesión local cerrada. Revocación sin confirmar.";

    @FXML protected VBox cajaVerticalPanel;
    @FXML protected Label etiquetaUsuario;
    @FXML protected Label etiquetaLlave;
    @FXML protected Label etiquetaEstado;
    @FXML protected Button botonRegistrarLlave;
    @FXML protected Button botonGenerarAlmacen;
    @FXML protected ListView<FilaVista> listaFilas;
    @FXML protected TextArea areaTextoDetalle;

    protected SesionCliente sesion;
    protected OperacionesClienteServicio operaciones;

    private Path rutaAlmacen;
    private String alias;

    public void iniciar(SesionCliente sesionActiva) {
        sesion = sesionActiva;
        operaciones = new OperacionesClienteServicio(sesion);
        etiquetaUsuario.setText(sesion.getNombreUsuario());
        mostrarEstadoLlave();
        listaFilas.getSelectionModel().selectedItemProperty()
                .addListener((observable, filaAnterior, fila) -> cambiarSeleccion(fila));
    }

    public void liberarSesion() {
        Thread hilo = new Thread(sesion::close, HILO_LIMPIEZA);
        hilo.setDaemon(true);
        hilo.start();
    }

    @FXML
    protected void manejarConfigurarAlmacen() {
        TextField campoTextoRuta = crearCampo(INDICACION_RUTA_ALMACEN);
        TextField campoTextoAlias = crearCampo(INDICACION_ALIAS);
        if (rutaAlmacen != null) {
            campoTextoRuta.setText(rutaAlmacen.toString());
            campoTextoAlias.setText(alias);
        }
        Dialog<ButtonType> dialogo = crearDialogo(TITULO_ALMACEN,
                crearSelectorArchivo(campoTextoRuta, TITULO_SELECTOR_ALMACEN), campoTextoAlias);
        exigirCampos(dialogo, campoTextoRuta.textProperty().isEmpty().or(campoTextoAlias.textProperty().isEmpty()));
        if (fueAceptado(dialogo)) {
            guardarAlmacen(campoTextoRuta.getText().trim(), campoTextoAlias.getText().trim());
        }
    }

    @FXML
    protected void manejarGenerarAlmacen() {
        TextField campoTextoRuta = crearCampo(INDICACION_RUTA_ALMACEN);
        campoTextoRuta.setText(crearRutaPredeterminada().toString());
        CampoSecreto campoSecretoContrasena = crearCampoContrasenaAlmacen();
        CampoSecreto campoSecretoConfirmacion = crearCampoContrasenaAlmacen();
        campoSecretoConfirmacion.setPromptText(INDICACION_CONFIRMAR_CONTRASENA);
        Label etiquetaExplicacion = new Label(EXPLICACION_GENERAR_ALMACEN);
        etiquetaExplicacion.setWrapText(true);
        Dialog<ButtonType> dialogo = crearDialogo(TITULO_GENERAR_ALMACEN, etiquetaExplicacion,
                crearSelectorArchivoNuevo(campoTextoRuta), crearEntradaContrasena(campoSecretoContrasena),
                crearEntradaContrasena(campoSecretoConfirmacion));
        exigirCampos(dialogo, campoTextoRuta.textProperty().isEmpty()
                .or(campoSecretoContrasena.textProperty().length().lessThan(LONGITUD_MINIMA_CONTRASENA_ALMACEN))
                .or(campoSecretoConfirmacion.textProperty().isEmpty()));
        boolean fueConfirmado = fueAceptado(dialogo);
        char[] contrasena = campoSecretoContrasena.consumir();
        char[] confirmacion = campoSecretoConfirmacion.consumir();
        boolean coinciden = Arrays.equals(contrasena, confirmacion);
        Arrays.fill(confirmacion, CARACTER_NULO);
        if (fueConfirmado && coinciden) {
            generarAlmacen(campoTextoRuta.getText().trim(), contrasena);
        } else {
            Arrays.fill(contrasena, CARACTER_NULO);
            mostrarErrorSiConfirmo(fueConfirmado, CONTRASENAS_DISTINTAS);
        }
    }

    @FXML
    protected void manejarRegistrarLlave() {
        if (!tieneAlmacen()) {
            return;
        }
        CampoSecreto campoSecretoAlmacen = crearCampoContrasenaAlmacen();
        Dialog<ButtonType> dialogo = crearDialogo(TITULO_REGISTRAR_LLAVE,
                new Label(ETIQUETA_ALMACEN + rutaAlmacen.getFileName() + ETIQUETA_ALIAS + alias),
                crearEntradaContrasena(campoSecretoAlmacen));
        exigirCampos(dialogo, campoSecretoAlmacen.textProperty().isEmpty());
        if (!fueAceptado(dialogo)) {
            campoSecretoAlmacen.limpiarSecreto();
            return;
        }
        CredencialesAlmacen credenciales = crearCredenciales(campoSecretoAlmacen);
        ejecutar(AccionPermitida.REGISTRAR_LLAVE, () -> {
            operaciones.registrarLlave(credenciales);
            return LLAVE_REGISTRADA;
        }, mensaje -> {
            mostrarEstadoLlave();
            ValidacionManejador.mostrarExito(etiquetaEstado, mensaje);
        });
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

    protected boolean estaListoParaFirmar() {
        if (!tieneAlmacen()) {
            return false;
        }
        if (!sesion.tieneLlaveRegistrada()) {
            ValidacionManejador.mostrarError(etiquetaEstado, LLAVE_SIN_REGISTRAR);
            return false;
        }
        return true;
    }

    protected CredencialesAlmacen crearCredenciales(CampoSecreto campoSecretoAlmacen) {
        CredencialesAlmacen credenciales = new CredencialesAlmacen();
        credenciales.setRutaAlmacen(rutaAlmacen);
        credenciales.setAlias(alias);
        credenciales.setContrasena(campoSecretoAlmacen.consumir());
        return credenciales;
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
        ValidacionManejador.mostrarInformacion(etiquetaEstado, PROCESANDO);
        tarea.setOnSucceeded(evento -> {
            raiz.setDisable(false);
            alCompletar.accept(tarea.getValue());
        });
        tarea.setOnFailed(evento -> {
            raiz.setDisable(false);
            Throwable error = tarea.getException();
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, accion.getCodigo(), error);
            ValidacionManejador.mostrarError(etiquetaEstado, describirFallo(error));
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
        return crearSelector(campoTextoRuta, titulo,
                selector -> selector.showOpenDialog(cajaVerticalPanel.getScene().getWindow()));
    }

    protected static void exigirCampos(Dialog<ButtonType> dialogo, BooleanBinding estaIncompleto) {
        getBotonAceptar(dialogo).disableProperty().bind(estaIncompleto);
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

    protected static HBox crearEntradaContrasena(CampoSecreto campoSecretoAlmacen) {
        Button botonTeclado = new Button(BOTON_TECLADO);
        botonTeclado.setAccessibleText(TEXTO_ACCESIBLE_TECLADO);
        botonTeclado.setOnAction(evento -> TecladoTexto.mostrar(campoSecretoAlmacen, CAMPO_CONTRASENA_ALMACEN));
        HBox.setHgrow(campoSecretoAlmacen, Priority.ALWAYS);
        return new HBox(ESPACIO_FILA, campoSecretoAlmacen, botonTeclado);
    }

    protected static CampoSecreto crearCampoContrasenaAlmacen() {
        CampoSecreto campoSecretoAlmacen = new CampoSecreto();
        campoSecretoAlmacen.setPromptText(INDICACION_CONTRASENA_ALMACEN);
        return campoSecretoAlmacen;
    }

    private void guardarAlmacen(String ruta, String aliasLlave) {
        try {
            if (ruta.isEmpty() || aliasLlave.isEmpty()) {
                rutaAlmacen = null;
                ValidacionManejador.mostrarError(etiquetaEstado, ALMACEN_INCOMPLETO);
            } else {
                rutaAlmacen = Paths.get(ruta);
                alias = aliasLlave;
                ValidacionManejador.mostrarExito(etiquetaEstado, ALMACEN_SELECCIONADO);
                REGISTRADOR.log(Level.INFO, LLAVE_CONFIGURADA);
            }
            mostrarEstadoLlave();
        } catch (InvalidPathException e) {
            ValidacionManejador.mostrarError(etiquetaEstado, RUTA_ALMACEN_INVALIDA);
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, ACCION_CONFIGURAR_LLAVE, e);
        }
    }

    private HBox crearSelectorArchivoNuevo(TextField campoTextoRuta) {
        return crearSelector(campoTextoRuta, TITULO_SELECTOR_NUEVO_ALMACEN, selector -> {
            Path rutaPredeterminada = crearRutaPredeterminada();
            selector.setInitialDirectory(rutaPredeterminada.getParent().toFile());
            selector.setInitialFileName(rutaPredeterminada.getFileName().toString());
            selector.getExtensionFilters().add(
                    new FileChooser.ExtensionFilter(DESCRIPCION_FILTRO_ALMACEN, PATRON_FILTRO_ALMACEN));
            return selector.showSaveDialog(cajaVerticalPanel.getScene().getWindow());
        });
    }

    private HBox crearSelector(TextField campoTextoRuta, String titulo, Function<FileChooser, File> mostrarSelector) {
        Button botonExaminar = new Button(BOTON_EXAMINAR);
        botonExaminar.setOnAction(evento -> {
            FileChooser selector = new FileChooser();
            selector.setTitle(titulo);
            File archivo = mostrarSelector.apply(selector);
            if (archivo != null) {
                campoTextoRuta.setText(archivo.getAbsolutePath());
            }
        });
        HBox.setHgrow(campoTextoRuta, Priority.ALWAYS);
        return new HBox(ESPACIO_FILA, campoTextoRuta, botonExaminar);
    }

    private Path crearRutaPredeterminada() {
        return Paths.get(System.getProperty(PROPIEDAD_CARPETA_USUARIO), sesion.getNombreUsuario() + EXTENSION_ALMACEN);
    }

    private void generarAlmacen(String ruta, char[] contrasena) {
        try {
            Path rutaNueva = Paths.get(ruta);
            if (Files.exists(rutaNueva)) {
                Arrays.fill(contrasena, CARACTER_NULO);
                ValidacionManejador.mostrarError(etiquetaEstado, ALMACEN_YA_EXISTE);
            } else {
                CredencialesAlmacen credenciales = new CredencialesAlmacen();
                credenciales.setRutaAlmacen(rutaNueva);
                credenciales.setAlias(ALIAS_PREDETERMINADO);
                credenciales.setContrasena(contrasena);
                ejecutar(AccionPermitida.REGISTRAR_LLAVE, () -> {
                    operaciones.generarYRegistrarLlave(credenciales);
                    return rutaNueva;
                }, this::aplicarAlmacenGenerado);
            }
        } catch (InvalidPathException e) {
            Arrays.fill(contrasena, CARACTER_NULO);
            ValidacionManejador.mostrarError(etiquetaEstado, RUTA_ALMACEN_INVALIDA);
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, ACCION_GENERAR_ALMACEN, e);
        }
    }

    private void aplicarAlmacenGenerado(Path rutaGenerada) {
        rutaAlmacen = rutaGenerada;
        alias = ALIAS_PREDETERMINADO;
        mostrarEstadoLlave();
        ValidacionManejador.mostrarExito(etiquetaEstado, ALMACEN_GENERADO);
        REGISTRADOR.log(Level.INFO, LLAVE_CONFIGURADA);
    }

    private void mostrarErrorSiConfirmo(boolean fueConfirmado, String mensaje) {
        if (fueConfirmado) {
            ValidacionManejador.mostrarError(etiquetaEstado, mensaje);
        }
    }

    private boolean tieneAlmacen() {
        if (rutaAlmacen == null) {
            ValidacionManejador.mostrarError(etiquetaEstado, ALMACEN_FALTANTE);
            return false;
        }
        return true;
    }

    private void mostrarEstadoLlave() {
        String registro = sesion.tieneLlaveRegistrada() ? LLAVE_REGISTRADA : LLAVE_PENDIENTE;
        Object almacen = rutaAlmacen == null ? SIN_ALMACEN : rutaAlmacen.getFileName();
        etiquetaLlave.setText(registro + SEPARADOR_DETALLE + almacen);
        botonRegistrarLlave.setDisable(sesion.tieneLlaveRegistrada());
        botonGenerarAlmacen.setDisable(sesion.tieneLlaveRegistrada());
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

package securevault.cliente.controlador;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.function.Consumer;

import javafx.beans.binding.BooleanBinding;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.Spinner;
import javafx.scene.control.SpinnerValueFactory;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

import securevault.cliente.app.NavegadorCliente;
import securevault.cliente.componente.CampoSecreto;
import securevault.cliente.componente.TecladoTexto;
import securevault.cliente.componente.TecladoVirtual;
import securevault.cliente.red.OperacionesCliente;
import securevault.cliente.red.OperacionesCliente.Fila;
import securevault.cliente.red.OperacionesCliente.OrdenRevisada;
import securevault.cliente.red.SesionCliente;
import securevault.comun.AccionPermitida;
import securevault.comun.ExcepcionSeguridad;
import securevault.comun.ExcepcionValidacion;
import securevault.comun.RegistroOperaciones;
import securevault.comun.Rol;

public final class PanelRolController {
    @FXML
    private VBox panel;
    @FXML
    private Label usuario;
    @FXML
    private Label llave;
    @FXML
    private Label estado;
    @FXML
    private Button registrarLlave;
    @FXML
    private ListView<Fila> filas;
    @FXML
    private TextArea detalle;
    @FXML
    private Button revisar;
    @FXML
    private Button aprobar;
    @FXML
    private Button rechazar;
    @FXML
    private Spinner<Integer> limite;

    private SesionCliente sesion;
    private OperacionesCliente operaciones;
    private Path almacen;
    private String alias;
    private OrdenRevisada ordenRevisada;

    public void iniciar(SesionCliente sesionActiva) {
        sesion = sesionActiva;
        operaciones = new OperacionesCliente(sesion);
        usuario.setText(sesion.getUsuario());
        mostrarEstadoLlave();
        filas.getSelectionModel().selectedItemProperty().addListener(
                (observable, anterior, fila) -> cambiarSeleccion(fila));
        if (limite != null) {
            limite.setValueFactory(
                    new SpinnerValueFactory.IntegerSpinnerValueFactory(1, 500, 100));
        }
    }

    @FXML
    private void configurarLlave() {
        TextField ruta = campo("Ruta al archivo PKCS12", "rutaAlmacen");
        TextField nombre = campo("Alias de la llave RSA", "aliasAlmacen");
        if (almacen != null) {
            ruta.setText(almacen.toString());
            nombre.setText(alias);
        }
        Dialog<ButtonType> dialogo = dialogo("Seleccionar almacén local",
                selectorArchivo(ruta, "Seleccionar almacén PKCS12"), nombre);
        Button guardar = confirmar(dialogo, ruta.textProperty().isEmpty()
                .or(nombre.textProperty().isEmpty()));
        guardar.setId("confirmarAlmacen");
        if (aceptado(dialogo)) {
            try {
                almacen = Paths.get(ruta.getText().trim());
                alias = nombre.getText().trim();
                if (alias.isEmpty() || ruta.getText().trim().isEmpty()) {
                    almacen = null;
                    estado.setText("Indica la ruta y el alias del almacén.");
                } else {
                    estado.setText("Almacén local seleccionado.");
                    RegistroOperaciones.evento("CONFIGURAR_LLAVE", "EXITO");
                }
                mostrarEstadoLlave();
            } catch (IllegalArgumentException e) {
                estado.setText("La ruta del almacén no es válida.");
                RegistroOperaciones.error("CONFIGURAR_LLAVE", e);
            }
        }
    }

    @FXML
    private void registrarLlave() {
        if (!requiereAlmacen()) {
            return;
        }
        CampoSecreto clave = claveAlmacen();
        Dialog<ButtonType> dialogo = dialogo("Registrar llave pública",
                new Label("Almacén: " + almacen.getFileName() + " · Alias: " + alias),
                entradaClave(clave));
        confirmar(dialogo, clave.textProperty().isEmpty());
        if (!aceptado(dialogo)) {
            clave.limpiar();
            return;
        }
        char[] secreto = clave.consumir();
        ejecutar(AccionPermitida.REGISTRAR_LLAVE, () -> {
            operaciones.registrarLlave(almacen, alias, secreto);
            return "Llave pública registrada.";
        }, mensaje -> {
            mostrarEstadoLlave();
            estado.setText(mensaje);
        });
    }

    @FXML
    private void crearOrden() {
        if (!listaParaFirmar()) {
            return;
        }
        TextField monto = campo("Monto, por ejemplo 1250.00", "montoOrden");
        TextField beneficiario = campo("Beneficiario", "beneficiarioOrden");
        TextField descripcion = campo("Descripción", "descripcionOrden");
        TextField respaldo = campo("Ruta al respaldo (hasta 512 KB)", "respaldo");
        CampoSecreto clave = claveAlmacen();
        Dialog<ButtonType> dialogo = dialogo("Crear y firmar orden",
                monto, beneficiario, descripcion,
                selectorArchivo(respaldo, "Seleccionar respaldo"),
                entradaClave(clave));
        confirmar(dialogo, monto.textProperty().isEmpty()
                .or(beneficiario.textProperty().isEmpty())
                .or(descripcion.textProperty().isEmpty())
                .or(respaldo.textProperty().isEmpty())
                .or(clave.textProperty().isEmpty()));
        if (!aceptado(dialogo)) {
            clave.limpiar();
            return;
        }
        Path documento;
        try {
            documento = Paths.get(respaldo.getText().trim());
        } catch (IllegalArgumentException e) {
            clave.limpiar();
            estado.setText("La ruta del respaldo no es válida.");
            return;
        }
        char[] secreto = clave.consumir();
        String importe = monto.getText().trim();
        String nombre = beneficiario.getText().trim();
        String concepto = descripcion.getText().trim();
        ejecutar(AccionPermitida.CREAR_ORDEN, () -> operaciones.crearOrden(
                importe, nombre, concepto,
                documento, almacen, alias, secreto), id -> {
            filas.getItems().clear();
            detalle.clear();
            estado.setText("Orden #" + id + " registrada como pendiente.");
        });
    }

    @FXML
    private void listarOrdenes() {
        boolean pendientes = sesion.getRol() == Rol.AUTORIZADOR;
        limpiarFilas();
        AccionPermitida accion = pendientes ? AccionPermitida.LISTAR_PENDIENTES
                : AccionPermitida.LISTAR_MIS_ORDENES;
        ejecutar(accion, () -> operaciones.listarOrdenes(pendientes),
                this::mostrarFilas);
    }

    @FXML
    private void revisarOrden() {
        Fila seleccion = filas.getSelectionModel().getSelectedItem();
        invalidarRevision();
        detalle.clear();
        if (seleccion == null) {
            return;
        }
        ejecutar(AccionPermitida.OBTENER_ORDEN,
                () -> operaciones.revisarOrden(seleccion.getId()), orden -> {
            ordenRevisada = orden;
            detalle.setText(orden.getDetalle());
            aprobar.setDisable(!orden.puedeDecidir());
            rechazar.setDisable(!orden.puedeDecidir());
            estado.setText(orden.puedeDecidir() ? "Orden lista para decidir."
                    : "La orden no reúne las condiciones para decidir.");
            if (!orden.puedeDecidir()) {
                RegistroOperaciones.aviso("REVISAR_ORDEN",
                        "DECISION_NO_HABILITADA");
            }
        });
    }

    @FXML
    private void aprobarOrden() {
        decidir(true);
    }

    @FXML
    private void rechazarOrden() {
        decidir(false);
    }

    private void decidir(boolean aprobarOrden) {
        OrdenRevisada orden = ordenRevisada;
        if (orden == null || !orden.puedeDecidir() || !listaParaFirmar()) {
            return;
        }
        String titulo = aprobarOrden ? "Confirmar aprobación" : "Confirmar rechazo";
        CampoSecreto clave = claveAlmacen();
        TecladoVirtual teclado = new TecladoVirtual();
        Dialog<ButtonType> dialogo = dialogo(titulo,
                new Label("Orden #" + filas.getSelectionModel()
                        .getSelectedItem().getId()), entradaClave(clave), teclado);
        Button confirmar = (Button) dialogo.getDialogPane()
                .lookupButton(ButtonType.OK);
        confirmar.addEventFilter(javafx.event.ActionEvent.ACTION, evento -> {
            if (clave.estaVacio() || !teclado.estaCompleto()) {
                dialogo.setHeaderText("Escribe la contraseña y los seis dígitos.");
                evento.consume();
            }
        });
        if (!aceptado(dialogo)) {
            clave.limpiar();
            teclado.limpiar();
            return;
        }
        char[] secreto = clave.consumir();
        char[] pin = teclado.consumir();
        ejecutar(AccionPermitida.DECIDIR_ORDEN, () -> operaciones.decidir(
                orden, aprobarOrden, almacen, alias, secreto, pin), resultado -> {
            limpiarFilas();
            estado.setText("Decisión registrada: " + resultado + ".");
        });
    }

    @FXML
    private void listarBitacora() {
        int cantidad = limite.getValue();
        limpiarFilas();
        ejecutar(AccionPermitida.LISTAR_BITACORA,
                () -> operaciones.listarBitacora(cantidad), this::mostrarFilas);
    }

    @FXML
    private void auditarBitacora() {
        limpiarFilas();
        ejecutar(AccionPermitida.AUDITAR_BITACORA,
                operaciones::auditarBitacora, resultado -> {
            detalle.setText(resultado);
            estado.setText("Verificación de bitácora completada.");
        });
    }

    @FXML
    private void cerrarSesion() {
        ejecutar(AccionPermitida.LOGOUT, () -> {
            try {
                sesion.cerrarSesion();
                return true;
            } catch (IOException | RuntimeException e) {
                RegistroOperaciones.aviso("LOGOUT", "REVOCACION_NO_CONFIRMADA "
                        + e.getClass().getSimpleName());
                return false;
            }
        }, revocada -> {
            Stage escenario = (Stage) panel.getScene().getWindow();
            try {
                NavegadorCliente.mostrarAcceso(escenario);
                if (!revocada) {
                    Label aviso = (Label) escenario.getScene()
                            .lookup("#estadoAcceso");
                    aviso.setText("Sesión local cerrada. Revocación sin confirmar.");
                }
            } catch (IOException | RuntimeException e) {
                RegistroOperaciones.error("ABRIR_ACCESO", e);
                escenario.close();
            }
        });
    }

    public void liberarSesion() {
        Thread hilo = new Thread(sesion::close, "securevault-limpiar-sesion");
        hilo.setDaemon(true);
        hilo.start();
    }

    private void limpiarFilas() {
        filas.getItems().clear();
        detalle.clear();
        invalidarRevision();
    }

    private void mostrarFilas(List<Fila> registros) {
        filas.getItems().setAll(registros);
        estado.setText(registros.isEmpty() ? "Sin registros."
                : "Registros recibidos: " + registros.size());
    }

    private void cambiarSeleccion(Fila fila) {
        invalidarRevision();
        detalle.setText(fila == null ? "" : fila.getDetalle());
        if (revisar != null) {
            revisar.setDisable(fila == null);
        }
    }

    private void invalidarRevision() {
        ordenRevisada = null;
        if (aprobar != null) {
            aprobar.setDisable(true);
            rechazar.setDisable(true);
        }
    }

    private boolean requiereAlmacen() {
        if (almacen == null) {
            estado.setText("Selecciona tu almacén PKCS12 y su alias.");
            return false;
        }
        return true;
    }

    private boolean listaParaFirmar() {
        if (!requiereAlmacen()) {
            return false;
        }
        if (!sesion.tieneLlaveRegistrada()) {
            estado.setText("Registra tu llave pública antes de firmar.");
            return false;
        }
        return true;
    }

    private void mostrarEstadoLlave() {
        String registro = sesion.tieneLlaveRegistrada()
                ? "Llave pública registrada" : "Llave pública pendiente";
        llave.setText(registro + " · " + (almacen == null
                ? "Sin almacén local seleccionado" : almacen.getFileName()));
        registrarLlave.setDisable(sesion.tieneLlaveRegistrada());
    }

    private <T> void ejecutar(AccionPermitida operacion,
                              Callable<T> accion, Consumer<T> alCompletar) {
        Task<T> tarea = new Task<T>() {
            @Override
            protected T call() throws Exception {
                return accion.call();
            }
        };
        javafx.scene.Parent raiz = panel.getScene().getRoot();
        raiz.setDisable(true);
        estado.setText("Procesando…");
        tarea.setOnSucceeded(evento -> {
            raiz.setDisable(false);
            alCompletar.accept(tarea.getValue());
        });
        tarea.setOnFailed(evento -> {
            raiz.setDisable(false);
            Throwable error = tarea.getException();
            RegistroOperaciones.error(operacion.name(), error);
            if (error instanceof ExcepcionValidacion
                    || error instanceof ExcepcionSeguridad) {
                estado.setText(error.getMessage());
            } else if (error instanceof GeneralSecurityException) {
                estado.setText("No se pudo usar la llave local. Revisa la contraseña y el alias.");
            } else if (error instanceof IOException) {
                estado.setText("No se pudo completar la operación de red o de archivo.");
            } else {
                estado.setText("No se pudo completar la operación.");
            }
        });
        Thread hilo = new Thread(tarea, "securevault-operacion");
        hilo.setDaemon(true);
        hilo.start();
    }

    private Dialog<ButtonType> dialogo(String titulo, javafx.scene.Node... campos) {
        Dialog<ButtonType> dialogo = new Dialog<>();
        dialogo.initOwner(panel.getScene().getWindow());
        dialogo.setTitle(titulo);
        VBox contenido = new VBox(10, campos);
        contenido.setPrefWidth(440);
        dialogo.getDialogPane().setContent(contenido);
        dialogo.getDialogPane().getButtonTypes().addAll(
                ButtonType.OK, ButtonType.CANCEL);
        return dialogo;
    }

    private static Button confirmar(Dialog<ButtonType> dialogo,
                                    BooleanBinding incompleto) {
        Button boton = (Button) dialogo.getDialogPane()
                .lookupButton(ButtonType.OK);
        boton.disableProperty().bind(incompleto);
        return boton;
    }

    private static boolean aceptado(Dialog<ButtonType> dialogo) {
        Optional<ButtonType> respuesta = dialogo.showAndWait();
        return respuesta.isPresent() && respuesta.get() == ButtonType.OK;
    }

    private HBox selectorArchivo(TextField campo, String titulo) {
        Button explorar = new Button("Examinar…");
        explorar.setOnAction(evento -> {
            FileChooser selector = new FileChooser();
            selector.setTitle(titulo);
            File archivo = selector.showOpenDialog(panel.getScene().getWindow());
            if (archivo != null) {
                campo.setText(archivo.getAbsolutePath());
            }
        });
        HBox.setHgrow(campo, Priority.ALWAYS);
        return new HBox(6, campo, explorar);
    }

    private static TextField campo(String indicacion, String id) {
        TextField campo = new TextField();
        campo.setId(id);
        campo.setPromptText(indicacion);
        return campo;
    }

    private static HBox entradaClave(CampoSecreto clave) {
        Button teclado = new Button("Teclado virtual");
        teclado.setId("tecladoClaveAlmacen");
        teclado.setAccessibleText("Teclado virtual para contraseña del almacén");
        teclado.setOnAction(evento -> TecladoTexto.mostrar(
                clave, "Contraseña del almacén"));
        HBox.setHgrow(clave, Priority.ALWAYS);
        return new HBox(6, clave, teclado);
    }

    private static CampoSecreto claveAlmacen() {
        CampoSecreto clave = new CampoSecreto();
        clave.setId("claveAlmacen");
        clave.setPromptText("Contraseña del almacén PKCS12");
        return clave;
    }
}

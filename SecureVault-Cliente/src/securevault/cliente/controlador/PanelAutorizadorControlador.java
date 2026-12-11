package securevault.cliente.controlador;

import java.util.logging.Level;
import java.util.logging.Logger;

import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;

import securevault.cliente.aplicacion.ValidacionManejador;
import securevault.cliente.componente.CampoSecreto;
import securevault.cliente.componente.TecladoVirtual;
import securevault.cliente.dominio.CredencialesAlmacen;
import securevault.cliente.dominio.FilaVista;
import securevault.cliente.dominio.OrdenRevisada;
import securevault.cliente.dominio.SolicitudDecision;
import securevault.comun.AccionPermitida;
import securevault.comun.Decision;

public final class PanelAutorizadorControlador extends PanelRolControlador {

    private static final Logger REGISTRADOR = Logger.getLogger(PanelAutorizadorControlador.class.getName());
    private static final String DECISION_NO_HABILITADA = "REVISAR_ORDEN | DECISION_NO_HABILITADA";
    private static final String TITULO_APROBACION = "Confirmar aprobación";
    private static final String TITULO_RECHAZO = "Confirmar rechazo";
    private static final String ETIQUETA_ORDEN = "Orden #";
    private static final String DATOS_INCOMPLETOS = "Escribe la contraseña y los seis dígitos.";
    private static final String ORDEN_LISTA = "Orden lista para decidir.";
    private static final String ORDEN_NO_DECIDIBLE = "La orden no reúne las condiciones para decidir.";
    private static final String DECISION_REGISTRADA = "Decisión registrada: %s.";

    @FXML private Button botonRevisar;
    @FXML private Button botonAprobar;
    @FXML private Button botonRechazar;

    private OrdenRevisada ordenRevisada;

    @FXML
    private void manejarListarOrdenes() {
        limpiarFilas();
        ejecutar(AccionPermitida.LISTAR_PENDIENTES, () -> operaciones.listarOrdenes(true), this::mostrarFilas);
    }

    @FXML
    private void manejarRevisarOrden() {
        FilaVista seleccion = listaFilas.getSelectionModel().getSelectedItem();
        invalidarRevision();
        areaTextoDetalle.clear();
        if (seleccion == null) {
            return;
        }
        ejecutar(AccionPermitida.OBTENER_ORDEN, () -> operaciones.revisarOrden(seleccion.getId()),
                this::mostrarRevision);
    }

    @FXML
    private void manejarAprobarOrden() {
        decidir(Decision.APROBADA);
    }

    @FXML
    private void manejarRechazarOrden() {
        decidir(Decision.RECHAZADA);
    }

    @Override
    protected void cambiarSeleccion(FilaVista fila) {
        invalidarRevision();
        super.cambiarSeleccion(fila);
        botonRevisar.setDisable(fila == null);
    }

    @Override
    protected void limpiarFilas() {
        super.limpiarFilas();
        invalidarRevision();
    }

    private void mostrarRevision(OrdenRevisada orden) {
        ordenRevisada = orden;
        areaTextoDetalle.setText(orden.getDetalle());
        botonAprobar.setDisable(!orden.esDecidible());
        botonRechazar.setDisable(!orden.esDecidible());
        if (orden.esDecidible()) {
            ValidacionManejador.mostrarExito(etiquetaEstado, ORDEN_LISTA);
        } else {
            ValidacionManejador.mostrarError(etiquetaEstado, ORDEN_NO_DECIDIBLE);
            REGISTRADOR.log(Level.WARNING, DECISION_NO_HABILITADA);
        }
    }

    private void decidir(Decision decision) {
        OrdenRevisada orden = ordenRevisada;
        boolean esDecidible = orden != null && orden.esDecidible();
        if (!esDecidible || !estaListoParaFirmar()) {
            return;
        }
        String titulo = decision == Decision.APROBADA ? TITULO_APROBACION : TITULO_RECHAZO;
        CampoSecreto campoSecretoAlmacen = crearCampoContrasenaAlmacen();
        TecladoVirtual tecladoVirtualPin = new TecladoVirtual();
        Dialog<ButtonType> dialogo = crearDialogo(titulo, new Label(ETIQUETA_ORDEN + orden.getId()),
                crearEntradaContrasena(campoSecretoAlmacen), tecladoVirtualPin);
        getBotonAceptar(dialogo).addEventFilter(ActionEvent.ACTION, evento -> {
            if (campoSecretoAlmacen.estaVacio() || !tecladoVirtualPin.estaCompleto()) {
                dialogo.setHeaderText(DATOS_INCOMPLETOS);
                evento.consume();
            }
        });
        if (!fueAceptado(dialogo)) {
            campoSecretoAlmacen.limpiarSecreto();
            tecladoVirtualPin.limpiarPin();
            return;
        }
        CredencialesAlmacen credenciales = crearCredenciales(campoSecretoAlmacen);
        SolicitudDecision solicitud = new SolicitudDecision();
        solicitud.setOrden(orden);
        solicitud.setDecision(decision);
        solicitud.setPin(tecladoVirtualPin.consumir());
        ejecutar(AccionPermitida.DECIDIR_ORDEN, () -> operaciones.decidir(solicitud, credenciales), estado -> {
            limpiarFilas();
            ValidacionManejador.mostrarExito(etiquetaEstado, String.format(DECISION_REGISTRADA, estado));
        });
    }

    private void invalidarRevision() {
        ordenRevisada = null;
        botonAprobar.setDisable(true);
        botonRechazar.setDisable(true);
    }
}

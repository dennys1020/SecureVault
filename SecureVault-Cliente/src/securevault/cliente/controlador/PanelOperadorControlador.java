package securevault.cliente.controlador;

import java.nio.file.InvalidPathException;
import java.nio.file.Paths;

import javafx.fxml.FXML;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.TextField;

import securevault.cliente.aplicacion.ValidacionManejador;
import securevault.cliente.componente.CampoSecreto;
import securevault.cliente.dominio.BorradorOrden;
import securevault.cliente.dominio.CredencialesAlmacen;
import securevault.comun.AccionPermitida;

public final class PanelOperadorControlador extends PanelRolControlador {

    private static final String TITULO_CREAR_ORDEN = "Crear y firmar orden";
    private static final String TITULO_SELECTOR_RESPALDO = "Seleccionar respaldo";
    private static final String INDICACION_MONTO = "Monto, por ejemplo 1250.00";
    private static final String INDICACION_BENEFICIARIO = "Beneficiario";
    private static final String INDICACION_DESCRIPCION = "Descripción";
    private static final String INDICACION_RESPALDO = "Ruta al respaldo (hasta 512 KB)";
    private static final String RUTA_RESPALDO_INVALIDA = "La ruta del respaldo no es válida.";
    private static final String ORDEN_REGISTRADA = "Orden #%s registrada como pendiente.";

    @FXML
    private void manejarCrearOrden() {
        if (!estaListoParaFirmar()) {
            return;
        }
        TextField campoTextoMonto = crearCampo(INDICACION_MONTO);
        TextField campoTextoBeneficiario = crearCampo(INDICACION_BENEFICIARIO);
        TextField campoTextoDescripcion = crearCampo(INDICACION_DESCRIPCION);
        TextField campoTextoRespaldo = crearCampo(INDICACION_RESPALDO);
        CampoSecreto campoSecretoAlmacen = crearCampoContrasenaAlmacen();
        Dialog<ButtonType> dialogo = crearDialogo(TITULO_CREAR_ORDEN, campoTextoMonto, campoTextoBeneficiario,
                campoTextoDescripcion, crearSelectorArchivo(campoTextoRespaldo, TITULO_SELECTOR_RESPALDO),
                crearEntradaContrasena(campoSecretoAlmacen));
        exigirCampos(dialogo, campoTextoMonto.textProperty().isEmpty()
                .or(campoTextoBeneficiario.textProperty().isEmpty())
                .or(campoTextoDescripcion.textProperty().isEmpty())
                .or(campoTextoRespaldo.textProperty().isEmpty())
                .or(campoSecretoAlmacen.textProperty().isEmpty()));
        if (!fueAceptado(dialogo)) {
            campoSecretoAlmacen.limpiarSecreto();
            return;
        }
        BorradorOrden borrador = new BorradorOrden();
        try {
            borrador.setRutaRespaldo(Paths.get(campoTextoRespaldo.getText().trim()));
        } catch (InvalidPathException e) {
            campoSecretoAlmacen.limpiarSecreto();
            ValidacionManejador.mostrarError(etiquetaEstado, RUTA_RESPALDO_INVALIDA);
            return;
        }
        borrador.setMonto(campoTextoMonto.getText().trim());
        borrador.setBeneficiario(campoTextoBeneficiario.getText().trim());
        borrador.setDescripcion(campoTextoDescripcion.getText().trim());
        CredencialesAlmacen credenciales = crearCredenciales(campoSecretoAlmacen);
        ejecutar(AccionPermitida.CREAR_ORDEN, () -> operaciones.crearOrden(borrador, credenciales), idOrden -> {
            limpiarFilas();
            ValidacionManejador.mostrarExito(etiquetaEstado, String.format(ORDEN_REGISTRADA, idOrden));
        });
    }

    @FXML
    private void manejarListarOrdenes() {
        limpiarFilas();
        ejecutar(AccionPermitida.LISTAR_MIS_ORDENES, () -> operaciones.listarOrdenes(false), this::mostrarFilas);
    }
}

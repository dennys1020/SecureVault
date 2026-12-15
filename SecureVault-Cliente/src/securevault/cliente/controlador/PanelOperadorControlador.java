package securevault.cliente.controlador;

import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;

import javafx.beans.binding.BooleanBinding;
import javafx.fxml.FXML;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.TextField;

import securevault.cliente.aplicacion.ValidacionManejador;
import securevault.cliente.dominio.BorradorOrden;
import securevault.comun.AccionPermitida;
import securevault.comun.Beneficiario;
import securevault.comun.Descripcion;
import securevault.comun.Monto;
import securevault.comun.ValidacionExcepcion;

public final class PanelOperadorControlador extends PanelRolControlador {

    private static final String TITULO_CREAR_ORDEN = "Crear y firmar orden";
    private static final String TITULO_SELECTOR_RESPALDO = "Seleccionar respaldo";
    private static final String INDICACION_MONTO = "Monto, por ejemplo 1250.00";
    private static final String INDICACION_BENEFICIARIO = "Beneficiario";
    private static final String INDICACION_DESCRIPCION = "Descripción";
    private static final String INDICACION_RESPALDO = "Ruta al respaldo (hasta 512 KB)";
    private static final String RUTA_RESPALDO_INVALIDA = "La ruta del respaldo no es válida.";
    private static final String RESPALDO_NO_ENCONTRADO = "No se encontró el archivo de respaldo.";
    private static final String ORDEN_NO_GUARDADA = "La orden no se guardó";
    private static final String ORDEN_REGISTRADA = "Orden #%s registrada como pendiente.";

    @FXML
    private void manejarCrearOrden() {
        CamposOrden campos = new CamposOrden();
        Dialog<ButtonType> dialogo = crearDialogo(TITULO_CREAR_ORDEN, campos.campoTextoMonto,
                campos.campoTextoBeneficiario, campos.campoTextoDescripcion,
                crearSelectorArchivo(campos.campoTextoRespaldo, TITULO_SELECTOR_RESPALDO));
        exigirCampos(dialogo, campos.estaIncompleto());
        aceptarSinCerrar(dialogo, () -> registrarOrden(dialogo, campos));
        dialogo.show();
    }

    @FXML
    private void manejarListarOrdenes() {
        limpiarFilas();
        ejecutar(AccionPermitida.LISTAR_MIS_ORDENES, () -> operaciones.listarOrdenes(false), this::mostrarFilas);
    }

    private void registrarOrden(Dialog<ButtonType> dialogo, CamposOrden campos) {
        try {
            BorradorOrden borrador = campos.aBorrador();
            ejecutar(AccionPermitida.CREAR_ORDEN, () -> operaciones.crearOrden(borrador), idOrden -> {
                dialogo.close();
                limpiarFilas();
                ValidacionManejador.mostrarExito(etiquetaEstado, String.format(ORDEN_REGISTRADA, idOrden));
            });
        } catch (ValidacionExcepcion e) {
            ValidacionManejador.mostrarError(etiquetaEstado, e.getMessage());
            mostrarErrorEnDialogo(dialogo, ORDEN_NO_GUARDADA, e.getMessage());
        }
    }

    /** Campos del diálogo; los valida con las mismas primitivas de dominio que usa el servidor. */
    private static final class CamposOrden {

        private final TextField campoTextoMonto = crearCampo(INDICACION_MONTO);
        private final TextField campoTextoBeneficiario = crearCampo(INDICACION_BENEFICIARIO);
        private final TextField campoTextoDescripcion = crearCampo(INDICACION_DESCRIPCION);
        private final TextField campoTextoRespaldo = crearCampo(INDICACION_RESPALDO);

        private BooleanBinding estaIncompleto() {
            return campoTextoMonto.textProperty().isEmpty()
                    .or(campoTextoBeneficiario.textProperty().isEmpty())
                    .or(campoTextoDescripcion.textProperty().isEmpty())
                    .or(campoTextoRespaldo.textProperty().isEmpty());
        }

        private BorradorOrden aBorrador() {
            BorradorOrden borrador = new BorradorOrden();
            borrador.setMonto(new Monto(campoTextoMonto.getText().trim()).aTextoCanonico());
            borrador.setBeneficiario(new Beneficiario(campoTextoBeneficiario.getText().trim()).getValor());
            borrador.setDescripcion(new Descripcion(campoTextoDescripcion.getText().trim()).getValor());
            borrador.setRutaRespaldo(leerRutaRespaldo());
            return borrador;
        }

        private Path leerRutaRespaldo() {
            Path ruta;
            try {
                ruta = Paths.get(campoTextoRespaldo.getText().trim());
            } catch (InvalidPathException e) {
                throw new ValidacionExcepcion(RUTA_RESPALDO_INVALIDA);
            }
            if (!Files.isRegularFile(ruta)) {
                throw new ValidacionExcepcion(RESPALDO_NO_ENCONTRADO);
            }
            return ruta;
        }
    }
}

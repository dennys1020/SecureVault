package securevault.cliente.controlador;

import javafx.fxml.FXML;
import javafx.scene.control.Spinner;
import javafx.scene.control.SpinnerValueFactory;

import securevault.cliente.aplicacion.ValidacionManejador;
import securevault.cliente.servicio.SesionCliente;
import securevault.comun.AccionPermitida;

public final class PanelAuditorControlador extends PanelRolControlador {

    private static final int LIMITE_MINIMO = 1;
    private static final int LIMITE_MAXIMO = 500;
    private static final int LIMITE_PREDETERMINADO = 100;
    private static final String VERIFICACION_COMPLETADA = "Verificación de bitácora completada.";

    @FXML private Spinner<Integer> selectorLimite;

    @Override
    public void iniciar(SesionCliente sesionActiva) {
        super.iniciar(sesionActiva);
        selectorLimite.setValueFactory(new SpinnerValueFactory.IntegerSpinnerValueFactory(
                LIMITE_MINIMO, LIMITE_MAXIMO, LIMITE_PREDETERMINADO));
    }

    @FXML
    private void manejarListarBitacora() {
        int limite = selectorLimite.getValue();
        limpiarFilas();
        ejecutar(AccionPermitida.LISTAR_BITACORA, () -> operaciones.listarBitacora(limite), this::mostrarFilas);
    }

    @FXML
    private void manejarAuditarBitacora() {
        limpiarFilas();
        ejecutar(AccionPermitida.AUDITAR_BITACORA, operaciones::auditarBitacora, resultado -> {
            areaTextoDetalle.setText(resultado);
            ValidacionManejador.mostrarExito(etiquetaEstado, VERIFICACION_COMPLETADA);
        });
    }
}

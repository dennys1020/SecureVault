package securevault.cliente.componente;

import java.io.IOException;
import java.io.UncheckedIOException;

import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.control.Button;
import javafx.scene.layout.VBox;

public final class TecladoVirtual extends VBox {

    private static final String RUTA_VISTA = "/securevault/cliente/vista/TecladoVirtual.fxml";
    private static final int LONGITUD_PIN = 6;
    private static final int PRIMER_CARACTER = 0;
    private static final String TECLADO_NO_CARGADO = "No se pudo cargar el teclado";

    @FXML private CampoSecreto campoSecretoPin;

    public TecladoVirtual() {
        FXMLLoader cargador = new FXMLLoader(TecladoVirtual.class.getResource(RUTA_VISTA));
        cargador.setRoot(this);
        cargador.setController(this);
        try {
            cargador.load();
        } catch (IOException e) {
            throw new UncheckedIOException(TECLADO_NO_CARGADO, e);
        }
        campoSecretoPin.setLongitudMaxima(LONGITUD_PIN);
        campoSecretoPin.usarSoloTecladoVirtual();
    }

    public boolean estaCompleto() {
        return campoSecretoPin.getLongitud() == LONGITUD_PIN;
    }

    public char[] consumir() {
        return campoSecretoPin.consumir();
    }

    public void limpiarPin() {
        campoSecretoPin.limpiarSecreto();
    }

    @FXML
    private void manejarDigito(ActionEvent evento) {
        Button botonDigito = (Button) evento.getSource();
        campoSecretoPin.escribirDigito(botonDigito.getText().charAt(PRIMER_CARACTER));
    }

    @FXML
    private void manejarBorrar() {
        campoSecretoPin.borrarUltimo();
    }

    @FXML
    private void manejarLimpiar() {
        limpiarPin();
    }
}

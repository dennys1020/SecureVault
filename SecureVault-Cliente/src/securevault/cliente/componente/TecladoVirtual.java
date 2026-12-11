package securevault.cliente.componente;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URL;

import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.control.Button;
import javafx.scene.layout.VBox;

public final class TecladoVirtual extends VBox {
    private static final int LONGITUD_PIN = 6;

    @FXML
    private CampoSecreto pin;

    public TecladoVirtual() {
        URL recurso = TecladoVirtual.class.getResource(
                "/securevault/cliente/vista/teclado-virtual.fxml");
        FXMLLoader cargador = new FXMLLoader(recurso);
        cargador.setRoot(this);
        cargador.setController(this);
        try {
            cargador.load();
        } catch (IOException e) {
            throw new UncheckedIOException("No se pudo cargar el teclado", e);
        }
        pin.setMaxLength(LONGITUD_PIN);
        pin.usarSoloTecladoVirtual();
    }

    public boolean estaCompleto() {
        return pin.longitud() == LONGITUD_PIN;
    }

    public char[] consumir() {
        return pin.consumir();
    }

    @FXML
    public void limpiar() {
        pin.limpiar();
    }

    @FXML
    private void ingresar(ActionEvent evento) {
        Button boton = (Button) evento.getSource();
        pin.ingresarDigito(boton.getText().charAt(0));
    }

    @FXML
    private void borrar() {
        pin.borrarUltimo();
    }
}

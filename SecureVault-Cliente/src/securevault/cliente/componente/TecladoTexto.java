package securevault.cliente.componente;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URL;

import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.geometry.Pos;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;

public final class TecladoTexto extends VBox {
    private static final String[] LETRAS = {
        "1234567890", "qwertyuiop", "asdfghjklñ", "zxcvbnm"
    };
    private static final String[] SIMBOLOS = {
        "!@#$%^&*()", "_+-=[]{}\\|", ";:'\",.<>?/", "~`áéíóúü¿¡"
    };
    private static final double ANCHO_TECLA = 45;
    private static final double ESPACIO_TECLAS = 6;

    private final TextField destino;

    @FXML
    private Label vistaPrevia;
    @FXML
    private VBox filas;
    @FXML
    private ToggleButton mayusculas;
    @FXML
    private ToggleButton simbolos;
    @FXML
    private String estiloTecla;
    @FXML
    private String resalteTecla;

    private TecladoTexto(TextField destino) {
        this.destino = destino;
        URL recurso = TecladoTexto.class.getResource(
                "/securevault/cliente/vista/teclado-texto.fxml");
        FXMLLoader cargador = new FXMLLoader(recurso);
        cargador.setRoot(this);
        cargador.setController(this);
        try {
            cargador.load();
        } catch (IOException e) {
            throw new UncheckedIOException("No se pudo abrir el teclado", e);
        }
        vistaPrevia.textProperty().bind(destino.textProperty());
        mostrarTeclas();
    }

    public static void mostrar(TextField destino, String nombreCampo) {
        TecladoTexto teclado = new TecladoTexto(destino);
        Dialog<ButtonType> dialogo = new Dialog<>();
        dialogo.initOwner(destino.getScene().getWindow());
        dialogo.setTitle("Teclado virtual");
        dialogo.setHeaderText(nombreCampo);
        dialogo.getDialogPane().setContent(teclado);
        dialogo.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);
        try {
            dialogo.showAndWait();
        } finally {
            teclado.vistaPrevia.textProperty().unbind();
            teclado.vistaPrevia.setText("");
        }
    }

    @FXML
    private void mostrarTeclas() {
        filas.getChildren().clear();
        String[] caracteres = simbolos.isSelected() ? SIMBOLOS : LETRAS;
        for (String fila : caracteres) {
            HBox teclas = new HBox(ESPACIO_TECLAS);
            teclas.setAlignment(Pos.CENTER);
            for (char caracter : fila.toCharArray()) {
                char valor = mayusculas.isSelected()
                        ? Character.toUpperCase(caracter) : caracter;
                BotonConResalte tecla = new BotonConResalte();
                tecla.setText(Character.toString(valor));
                tecla.setPrefWidth(ANCHO_TECLA);
                tecla.setStyle(estiloTecla);
                tecla.setColorResalte(resalteTecla);
                tecla.setOnAction(evento -> escribir(valor));
                teclas.getChildren().add(tecla);
            }
            filas.getChildren().add(teclas);
        }
    }

    @FXML
    private void espacio() {
        escribir(' ');
    }

    @FXML
    private void borrar() {
        if (destino instanceof CampoSecreto) {
            ((CampoSecreto) destino).borrarUltimo();
        } else {
            destino.deletePreviousChar();
        }
    }

    private void escribir(char caracter) {
        if (destino instanceof CampoSecreto) {
            ((CampoSecreto) destino).ingresarCaracter(caracter);
        } else {
            destino.replaceSelection(Character.toString(caracter));
        }
    }
}

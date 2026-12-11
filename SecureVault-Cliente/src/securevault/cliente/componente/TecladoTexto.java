package securevault.cliente.componente;

import java.io.IOException;
import java.io.UncheckedIOException;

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

    private static final String RUTA_VISTA = "/securevault/cliente/vista/TecladoTexto.fxml";
    private static final String[] FILAS_LETRAS = {
        "1234567890", "qwertyuiop", "asdfghjklñ", "zxcvbnm"
    };
    private static final String[] FILAS_SIMBOLOS = {
        "!@#$%^&*()", "_+-=[]{}\\|", ";:'\",.<>?/", "~`áéíóúü¿¡"
    };
    private static final double ANCHO_TECLA = 45;
    private static final double ESPACIO_TECLAS = 6;
    private static final char ESPACIO = ' ';
    private static final String VACIO = "";
    private static final String TITULO_DIALOGO = "Teclado virtual";
    private static final String TECLADO_NO_CARGADO = "No se pudo abrir el teclado";

    private final TextField campoDestino;

    @FXML private Label etiquetaVistaPrevia;
    @FXML private VBox cajaVerticalFilas;
    @FXML private ToggleButton botonAlternoMayusculas;
    @FXML private ToggleButton botonAlternoSimbolos;
    @FXML private String estiloTecla;
    @FXML private String colorResalteTecla;

    private TecladoTexto(TextField campoDestino) {
        this.campoDestino = campoDestino;
        FXMLLoader cargador = new FXMLLoader(TecladoTexto.class.getResource(RUTA_VISTA));
        cargador.setRoot(this);
        cargador.setController(this);
        try {
            cargador.load();
        } catch (IOException e) {
            throw new UncheckedIOException(TECLADO_NO_CARGADO, e);
        }
        etiquetaVistaPrevia.textProperty().bind(campoDestino.textProperty());
        manejarMostrarTeclas();
    }

    public static void mostrar(TextField campoDestino, String nombreCampo) {
        TecladoTexto teclado = new TecladoTexto(campoDestino);
        Dialog<ButtonType> dialogo = new Dialog<>();
        dialogo.initOwner(campoDestino.getScene().getWindow());
        dialogo.setTitle(TITULO_DIALOGO);
        dialogo.setHeaderText(nombreCampo);
        dialogo.getDialogPane().setContent(teclado);
        dialogo.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);
        try {
            dialogo.showAndWait();
        } finally {
            teclado.etiquetaVistaPrevia.textProperty().unbind();
            teclado.etiquetaVistaPrevia.setText(VACIO);
        }
    }

    @FXML
    private void manejarMostrarTeclas() {
        cajaVerticalFilas.getChildren().clear();
        String[] filas = botonAlternoSimbolos.isSelected() ? FILAS_SIMBOLOS : FILAS_LETRAS;
        for (String fila : filas) {
            HBox cajaHorizontalTeclas = new HBox(ESPACIO_TECLAS);
            cajaHorizontalTeclas.setAlignment(Pos.CENTER);
            for (char caracter : fila.toCharArray()) {
                cajaHorizontalTeclas.getChildren().add(crearTecla(caracter));
            }
            cajaVerticalFilas.getChildren().add(cajaHorizontalTeclas);
        }
    }

    @FXML
    private void manejarEspacio() {
        escribir(ESPACIO);
    }

    @FXML
    private void manejarBorrar() {
        if (campoDestino instanceof CampoSecreto) {
            ((CampoSecreto) campoDestino).borrarUltimo();
        } else {
            campoDestino.deletePreviousChar();
        }
    }

    private BotonConResalte crearTecla(char caracter) {
        char valor = botonAlternoMayusculas.isSelected() ? Character.toUpperCase(caracter) : caracter;
        BotonConResalte tecla = new BotonConResalte();
        tecla.setText(Character.toString(valor));
        tecla.setPrefWidth(ANCHO_TECLA);
        tecla.setStyle(estiloTecla);
        tecla.setColorResalte(colorResalteTecla);
        tecla.setOnAction(evento -> escribir(valor));
        return tecla;
    }

    private void escribir(char caracter) {
        if (campoDestino instanceof CampoSecreto) {
            ((CampoSecreto) campoDestino).escribirCaracter(caracter);
        } else {
            campoDestino.replaceSelection(Character.toString(caracter));
        }
    }
}

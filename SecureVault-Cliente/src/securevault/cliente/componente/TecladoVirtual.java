package securevault.cliente.componente;

import javafx.scene.control.Button;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

public final class TecladoVirtual extends VBox {
    private static final int LONGITUD_PIN = 6;
    private final CampoSecreto pin = new CampoSecreto();

    public TecladoVirtual() {
        setSpacing(6);
        pin.setId("pinField");
        pin.getStyleClass().add("campo");
        pin.setPromptText("Código de 6 dígitos");
        pin.setMaxLength(LONGITUD_PIN);
        pin.usarSoloTecladoVirtual();
        GridPane teclas = new GridPane();
        teclas.setHgap(6);
        teclas.setVgap(6);
        String digitos = "1234567890";
        for (int indice = 0; indice < digitos.length(); indice++) {
            char digito = digitos.charAt(indice);
            Button boton = crearBoton(Character.toString(digito));
            boton.setId("digito" + digito);
            boton.getStyleClass().add("tecla");
            boton.setOnAction(evento -> pin.ingresarDigito(digito));
            teclas.add(boton, indice % 5, indice / 5);
        }
        Button borrar = crearBoton("Borrar");
        borrar.setId("borrarPin");
        borrar.getStyleClass().add("tecla-secundaria");
        borrar.setOnAction(evento -> pin.borrarUltimo());
        teclas.add(borrar, 5, 0);
        Button limpiar = crearBoton("Limpiar");
        limpiar.setId("limpiarPin");
        limpiar.getStyleClass().add("tecla-secundaria");
        limpiar.setOnAction(evento -> pin.limpiar());
        teclas.add(limpiar, 5, 1);
        getChildren().addAll(pin, teclas);
    }

    public boolean estaCompleto() {
        return pin.longitud() == LONGITUD_PIN;
    }

    public char[] consumir() {
        return pin.consumir();
    }

    public void limpiar() {
        pin.limpiar();
    }

    private static Button crearBoton(String texto) {
        Button boton = new Button(texto);
        boton.setMaxWidth(Double.MAX_VALUE);
        GridPane.setHgrow(boton, Priority.ALWAYS);
        return boton;
    }
}

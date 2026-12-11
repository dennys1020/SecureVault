package securevault.cliente.componente;

import java.util.Arrays;

import javafx.scene.control.TextField;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;

public final class CampoSecreto extends TextField {
    private static final int CAPACIDAD_MAXIMA = 128;
    private final char[] secreto = new char[CAPACIDAD_MAXIMA];
    private int longitud;
    private int maxLength = CAPACIDAD_MAXIMA;
    private boolean soloTecladoVirtual;

    public CampoSecreto() {
        setEditable(false);
        setPromptText("Contraseña");
        addEventFilter(KeyEvent.KEY_TYPED, this::capturar);
        addEventFilter(KeyEvent.KEY_PRESSED, this::editar);
    }

    private void capturar(KeyEvent evento) {
        String caracter = evento.getCharacter();
        if (caracter != null && !caracter.isEmpty()) {
            ingresarCaracter(caracter.charAt(0));
        }
        evento.consume();
    }

    private void editar(KeyEvent evento) {
        KeyCode tecla = evento.getCode();
        if (tecla == KeyCode.BACK_SPACE || tecla == KeyCode.DELETE) {
            if (!soloTecladoVirtual) {
                borrarUltimo();
            }
            evento.consume();
        } else if (evento.isControlDown() && tecla == KeyCode.V) {
            evento.consume();
        }
    }

    private void agregar(char valor) {
        if (longitud < maxLength) {
            secreto[longitud++] = valor;
            mostrarMascara();
        }
    }

    public void ingresarCaracter(char caracter) {
        if (!soloTecladoVirtual && !Character.isISOControl(caracter)) {
            agregar(caracter);
        }
    }

    public void ingresarDigito(char digito) {
        if (soloTecladoVirtual && digito >= '0' && digito <= '9') {
            agregar(digito);
        }
    }

    public void borrarUltimo() {
        if (longitud > 0) {
            secreto[--longitud] = '\0';
            mostrarMascara();
        }
    }

    private void mostrarMascara() {
        char[] mascara = new char[longitud];
        Arrays.fill(mascara, '\u2022');
        setText(new String(mascara));
        Arrays.fill(mascara, '\0');
        positionCaret(longitud);
    }

    public void setMaxLength(int maxLength) {
        if (maxLength < 1 || maxLength > secreto.length) {
            throw new IllegalArgumentException("maxLength fuera del rango permitido");
        }
        this.maxLength = maxLength;
        if (longitud > maxLength) {
            Arrays.fill(secreto, maxLength, longitud, '\0');
            longitud = maxLength;
            mostrarMascara();
        }
    }

    public void usarSoloTecladoVirtual() {
        soloTecladoVirtual = true;
        setFocusTraversable(false);
    }

    public int longitud() {
        return longitud;
    }

    public boolean estaVacio() {
        return longitud == 0;
    }

    public char[] consumir() {
        char[] copia = Arrays.copyOf(secreto, longitud);
        limpiar();
        return copia;
    }

    public void limpiar() {
        Arrays.fill(secreto, '\0');
        longitud = 0;
        clear();
    }
}
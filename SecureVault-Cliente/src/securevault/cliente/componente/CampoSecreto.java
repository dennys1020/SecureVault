package securevault.cliente.componente;

import java.util.Arrays;

import javafx.scene.control.TextField;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;

public final class CampoSecreto extends TextField {

    private static final int CAPACIDAD_MAXIMA = 128;
    private static final int LONGITUD_MINIMA = 1;
    private static final int LONGITUD_VACIA = 0;
    private static final int PRIMER_CARACTER = 0;
    private static final char CARACTER_NULO = '\0';
    private static final char CARACTER_MASCARA = '•';
    private static final char PRIMER_DIGITO = '0';
    private static final char ULTIMO_DIGITO = '9';
    private static final String INDICACION_PREDETERMINADA = "Contraseña";
    private static final String LONGITUD_MAXIMA_INVALIDA = "longitudMaxima fuera del rango permitido";

    private final char[] secreto = new char[CAPACIDAD_MAXIMA];
    private int longitud;
    private int longitudMaxima = CAPACIDAD_MAXIMA;
    private boolean esSoloTecladoVirtual;

    public CampoSecreto() {
        setEditable(false);
        setPromptText(INDICACION_PREDETERMINADA);
        addEventFilter(KeyEvent.KEY_TYPED, this::capturarTecla);
        addEventFilter(KeyEvent.KEY_PRESSED, this::atenderTeclaEdicion);
    }

    public void escribirCaracter(char caracter) {
        if (!esSoloTecladoVirtual && !Character.isISOControl(caracter)) {
            agregar(caracter);
        }
    }

    public void escribirDigito(char digito) {
        boolean esDigito = digito >= PRIMER_DIGITO && digito <= ULTIMO_DIGITO;
        if (esSoloTecladoVirtual && esDigito) {
            agregar(digito);
        }
    }

    public void borrarUltimo() {
        if (longitud > LONGITUD_VACIA) {
            secreto[--longitud] = CARACTER_NULO;
            mostrarMascara();
        }
    }

    public void setLongitudMaxima(int longitudMaxima) {
        if (longitudMaxima < LONGITUD_MINIMA || longitudMaxima > secreto.length) {
            throw new IllegalArgumentException(LONGITUD_MAXIMA_INVALIDA);
        }
        this.longitudMaxima = longitudMaxima;
        if (longitud > longitudMaxima) {
            Arrays.fill(secreto, longitudMaxima, longitud, CARACTER_NULO);
            longitud = longitudMaxima;
            mostrarMascara();
        }
    }

    public void usarSoloTecladoVirtual() {
        esSoloTecladoVirtual = true;
        setFocusTraversable(false);
    }

    public int getLongitud() {
        return longitud;
    }

    public boolean estaVacio() {
        return longitud == LONGITUD_VACIA;
    }

    public char[] consumir() {
        char[] copia = Arrays.copyOf(secreto, longitud);
        limpiarSecreto();
        return copia;
    }

    public void limpiarSecreto() {
        Arrays.fill(secreto, CARACTER_NULO);
        longitud = LONGITUD_VACIA;
        clear();
    }

    private void capturarTecla(KeyEvent evento) {
        String textoTecleado = evento.getCharacter();
        if (textoTecleado != null && !textoTecleado.isEmpty()) {
            escribirCaracter(textoTecleado.charAt(PRIMER_CARACTER));
        }
        evento.consume();
    }

    private void atenderTeclaEdicion(KeyEvent evento) {
        KeyCode codigoTecla = evento.getCode();
        boolean esTeclaBorrar = codigoTecla == KeyCode.BACK_SPACE || codigoTecla == KeyCode.DELETE;
        if (esTeclaBorrar) {
            if (!esSoloTecladoVirtual) {
                borrarUltimo();
            }
            evento.consume();
        } else if (evento.isControlDown() && codigoTecla == KeyCode.V) {
            evento.consume();
        }
    }

    private void agregar(char valor) {
        if (longitud < longitudMaxima) {
            secreto[longitud++] = valor;
            mostrarMascara();
        }
    }

    private void mostrarMascara() {
        char[] mascara = new char[longitud];
        Arrays.fill(mascara, CARACTER_MASCARA);
        setText(new String(mascara));
        Arrays.fill(mascara, CARACTER_NULO);
        positionCaret(longitud);
    }
}

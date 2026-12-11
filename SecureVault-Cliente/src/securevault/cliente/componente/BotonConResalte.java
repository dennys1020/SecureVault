package securevault.cliente.componente;

import javafx.scene.control.Button;

public final class BotonConResalte extends Button {

    private static final String ESTILO_FONDO = " -fx-background-color: %s;";

    private String colorResalte;
    private String estiloBase;

    public BotonConResalte() {
        hoverProperty().addListener((observable, estabaEncima, estaEncima) -> actualizarResalte(estaEncima));
    }

    public String getColorResalte() {
        return colorResalte;
    }

    public void setColorResalte(String colorResalte) {
        this.colorResalte = colorResalte;
    }

    private void actualizarResalte(boolean estaEncima) {
        if (estaEncima && colorResalte != null) {
            estiloBase = getStyle();
            setStyle(estiloBase + String.format(ESTILO_FONDO, colorResalte));
        } else if (estiloBase != null) {
            setStyle(estiloBase);
            estiloBase = null;
        }
    }
}

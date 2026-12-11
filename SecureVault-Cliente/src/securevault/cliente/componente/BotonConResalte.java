package securevault.cliente.componente;

import javafx.scene.control.Button;

public final class BotonConResalte extends Button {
    private String colorResalte;
    private String estiloBase;

    public BotonConResalte() {
        hoverProperty().addListener((observable, anterior, encima) -> {
            if (encima && colorResalte != null) {
                estiloBase = getStyle();
                setStyle(estiloBase + " -fx-background-color: "
                        + colorResalte + ";");
            } else if (estiloBase != null) {
                setStyle(estiloBase);
                estiloBase = null;
            }
        });
    }

    public String getColorResalte() {
        return colorResalte;
    }

    public void setColorResalte(String colorResalte) {
        this.colorResalte = colorResalte;
    }
}

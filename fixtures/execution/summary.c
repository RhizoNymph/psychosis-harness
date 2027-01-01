// Synthetic fixture. The reviewed descriptor fixes the column to "value".
#include <stdio.h>
int main(void) {
    FILE *f=fopen("inputs/sample.csv","r");
    char header[32];
    if(!f || !fgets(header,sizeof header,f)) return 2;
    double x,sum=0;
    int n=0;
    while(fscanf(f,"%lf",&x)==1){sum+=x;n++;}
    if(!feof(f)||!n) return 3;
    f=fopen("outputs/summary.csv","w");
    if(!f) return 4;
    fprintf(f,"mean\n%.1f\n",sum/n);
    if(fclose(f))return 5;
    f=fopen("outputs/result.toml","w");
    if(!f)return 6;
    fprintf(f,"interface_version=1\n[[artifacts]]\nname='summary'\npath='summary.csv'\nmedia_type='text/csv'\n"
        "[[observations]]\nmetric='sample_mean'\nvalue=%.1f\nunit='points'\nunit_key='fixture-01'\nn=%d\n"
        "artifact='summary'\nlocator='row 1, column mean'\n",sum/n,n);
    return fclose(f);
}

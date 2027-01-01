// A second program with different output names, units and types.
#include <stdio.h>
int main(void){
    FILE *f=fopen("inputs/sample.csv","r");
    int c, count=0;
    while((c=fgetc(f))!=EOF) if(c=='\n')count++;
    f=fopen("outputs/lines.txt","w");
    fprintf(f,"%d\n",count);
    if(fclose(f))return 3;
    f=fopen("outputs/result.toml","w");
    fprintf(f,"interface_version=1\n[[artifacts]]\nname='lines'\npath='lines.txt'\nmedia_type='text/plain'\n"
              "[[observations]]\nmetric='length'\nvalue=%d\nunit='lines'\nunit_key='fixture-01'\nn=1\nartifact='lines'\nlocator='line 1'\n",count);
    return fclose(f);
}

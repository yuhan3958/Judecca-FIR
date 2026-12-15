extern int judecca_entry(void);

int native_increment(int value) {
    return value + 1;
}

int main(void) {
    return judecca_entry() == 42 ? 0 : 1;
}

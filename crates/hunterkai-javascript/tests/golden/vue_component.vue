<template>
  <div v-html="html">{{ msg }}</div>
</template>

<script>
import api from "./api";
export default {
  data() { return { msg: "" }; },
};
</script>

<script setup lang="ts">
import { ref } from "vue";
const html = ref<string>("");
async function load(id: string) {
  html.value = await api.get("/items/" + id);
}
</script>

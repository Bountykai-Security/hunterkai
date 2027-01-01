<template>
  <article>
    <h2>{{ title }}</h2>
    <div class="body" v-html="body"></div>
    <aside :innerHTML="notes.join('<br>')"></aside>
    <p v-bind:outerHTML.prop="footer" :title="title"></p>
    <span :innerHTML.attr="ignored"></span>
    <i v-html="broken +"></i>
  </article>
</template>

<script setup lang="ts">
import { computed, ref } from "vue";
const props = defineProps<{ title: string; raw: string }>();
const title = computed(() => props.title);
const body = computed(() => props.raw);
const notes = ref<string[]>([]);
let footer = "";
function setFooter(text: string) {
  footer = text;
}
</script>
